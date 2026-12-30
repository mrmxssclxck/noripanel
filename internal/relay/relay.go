// Package relay implements a transparent TCP/UDP port forwarder for an entry VPS.
// It forwards fixed local ports to a single exit server without terminating TLS/REALITY,
// so all authentication, protocol handling and traffic accounting stay on the exit panel.
package relay

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultDialTimeout = 10 * time.Second
	defaultUDPTimeout  = 2 * time.Minute
)

type Options struct {
	ListenHost string
	TargetHost string
	Ports      []int
	SSH        *SSHConfig
}

type Relay struct {
	opts     Options
	ssh      *sshTransport
	mu       sync.Mutex
	closers  []io.Closer
	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// Start opens TCP and UDP listeners on each port and forwards them to TargetHost:port.
func Start(opts Options) (*Relay, error) {
	opts.ListenHost = strings.TrimSpace(opts.ListenHost)
	if opts.ListenHost == "" {
		opts.ListenHost = "0.0.0.0"
	}
	opts.TargetHost = strings.TrimSpace(opts.TargetHost)
	if opts.SSH != nil {
		// In SSH mode ports are always forwarded to the exit server's loopback listeners.
		opts.TargetHost = "127.0.0.1"
	}
	if opts.TargetHost == "" || strings.ContainsAny(opts.TargetHost, " /\\") || strings.Contains(opts.TargetHost, "://") {
		return nil, errors.New("relay: укажите корректный target host (IP или домен без схемы) или --ssh")
	}
	if len(opts.Ports) == 0 {
		return nil, errors.New("relay: не указаны порты")
	}
	seen := map[int]bool{}
	ports := make([]int, 0, len(opts.Ports))
	for _, p := range opts.Ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("relay: некорректный порт %d", p)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	opts.Ports = ports
	r := &Relay{opts: opts, stop: make(chan struct{})}
	var sshErr error
	if opts.SSH != nil {
		r.ssh, sshErr = newSSHTransport(*opts.SSH)
		if sshErr != nil {
			return nil, sshErr
		}
	}
	for _, port := range ports {
		var err error
		if r.ssh != nil {
			if err = r.startSSHTCP(port); err == nil {
				err = r.startSSHUDP(port)
			}
		} else {
			if err = r.startTCP(port); err == nil {
				err = r.startUDP(port)
			}
		}
		if err != nil {
			r.Close()
			return nil, err
		}
	}
	return r, nil
}

func (r *Relay) addCloser(c io.Closer) {
	r.mu.Lock()
	r.closers = append(r.closers, c)
	r.mu.Unlock()
}

func (r *Relay) Close() {
	r.stopOnce.Do(func() { close(r.stop) })
	r.mu.Lock()
	closers := r.closers
	r.closers = nil
	r.mu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
	if r.ssh != nil {
		r.ssh.Close()
	}
	r.wg.Wait()
}

func (r *Relay) startTCP(port int) error {
	addr := net.JoinHostPort(r.opts.ListenHost, strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("relay: listen tcp %s: %w", addr, err)
	}
	r.addCloser(ln)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go r.handleTCP(conn, net.JoinHostPort(r.opts.TargetHost, strconv.Itoa(port)))
		}
	}()
	return nil
}

func (r *Relay) handleTCP(client net.Conn, target string) {
	r.handleTCPWithDial(client, func() (net.Conn, error) {
		return net.DialTimeout("tcp", target, defaultDialTimeout)
	})
}

func (r *Relay) handleTCPWithDial(client net.Conn, dial func() (net.Conn, error)) {
	defer client.Close()
	upstream, err := dial()
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-r.stop:
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
	// Unblock the second copy if one side stalled.
	_ = client.SetDeadline(time.Now())
	_ = upstream.SetDeadline(time.Now())
}

type udpSession struct {
	upstream *net.UDPConn
	client   *net.UDPAddr
	server   *net.UDPConn
	lastSeen time.Time
}

func (r *Relay) startUDP(port int) error {
	addr := net.JoinHostPort(r.opts.ListenHost, strconv.Itoa(port))
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return fmt.Errorf("relay: resolve udp %s: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("relay: listen udp %s: %w", addr, err)
	}
	target, err := net.ResolveUDPAddr("udp", net.JoinHostPort(r.opts.TargetHost, strconv.Itoa(port)))
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("relay: resolve udp target: %w", err)
	}
	r.addCloser(conn)
	sessions := map[string]*udpSession{}
	var mu sync.Mutex
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 65535)
		for {
			n, client, err := conn.ReadFromUDP(buf)
			if err != nil {
				mu.Lock()
				for _, s := range sessions {
					_ = s.upstream.Close()
				}
				mu.Unlock()
				return
			}
			key := client.String()
			mu.Lock()
			s, ok := sessions[key]
			if !ok {
				up, derr := net.DialUDP("udp", nil, target)
				if derr != nil {
					mu.Unlock()
					continue
				}
				s = &udpSession{upstream: up, client: client, server: conn, lastSeen: time.Now()}
				sessions[key] = s
				go func(key string, sess *udpSession) {
					b := make([]byte, 65535)
					for {
						_ = sess.upstream.SetReadDeadline(time.Now().Add(defaultUDPTimeout))
						m, rerr := sess.upstream.Read(b)
						if rerr != nil {
							mu.Lock()
							delete(sessions, key)
							mu.Unlock()
							_ = sess.upstream.Close()
							return
						}
						mu.Lock()
						sess.lastSeen = time.Now()
						mu.Unlock()
						_, _ = sess.server.WriteToUDP(b[:m], sess.client)
					}
				}(key, s)
			}
			s.lastSeen = time.Now()
			up := s.upstream
			mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-defaultUDPTimeout)
				mu.Lock()
				for key, s := range sessions {
					if s.lastSeen.Before(cutoff) {
						delete(sessions, key)
						_ = s.upstream.Close()
					}
				}
				mu.Unlock()
			}
		}
	}()
	return nil
}
