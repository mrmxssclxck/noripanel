package relay

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

func (r *Relay) startSSHTCP(port int) error {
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
			go r.handleTCPWithDial(conn, func() (net.Conn, error) {
				return r.ssh.dialPort(port)
			})
		}
	}()
	return nil
}

type sshUDPSession struct {
	ch       net.Conn
	lastSeen time.Time
}

func (r *Relay) startSSHUDP(port int) error {
	addr := net.JoinHostPort(r.opts.ListenHost, strconv.Itoa(port))
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return fmt.Errorf("relay: resolve udp %s: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("relay: listen udp %s: %w", addr, err)
	}
	r.addCloser(conn)
	var mu sync.Mutex
	sessions := map[string]*sshUDPSession{}
	closeAll := func() {
		mu.Lock()
		for _, s := range sessions {
			_ = s.ch.Close()
		}
		sessions = map[string]*sshUDPSession{}
		mu.Unlock()
	}
	portHdr := make([]byte, 2)
	binary.BigEndian.PutUint16(portHdr, uint16(port))

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 65535)
		for {
			n, client, err := conn.ReadFromUDP(buf)
			if err != nil {
				closeAll()
				return
			}
			key := client.String()
			mu.Lock()
			s, ok := sessions[key]
			if !ok {
				ch, derr := r.ssh.dialAgent()
				if derr != nil {
					mu.Unlock()
					continue
				}
				if _, werr := ch.Write(portHdr); werr != nil {
					_ = ch.Close()
					mu.Unlock()
					continue
				}
				s = &sshUDPSession{ch: ch, lastSeen: time.Now()}
				sessions[key] = s
				go func(key string, sess *sshUDPSession, client *net.UDPAddr) {
					for {
						pkt, rerr := readFrame(sess.ch)
						if rerr != nil {
							break
						}
						mu.Lock()
						sess.lastSeen = time.Now()
						mu.Unlock()
						_, _ = conn.WriteToUDP(pkt, client)
					}
					mu.Lock()
					if sessions[key] == sess {
						delete(sessions, key)
					}
					mu.Unlock()
					_ = sess.ch.Close()
				}(key, s, client)
			}
			s.lastSeen = time.Now()
			ch := s.ch
			mu.Unlock()
			_ = writeFrame(ch, buf[:n])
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
				closeAll()
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-defaultUDPTimeout)
				mu.Lock()
				for key, s := range sessions {
					if s.lastSeen.Before(cutoff) {
						delete(sessions, key)
						_ = s.ch.Close()
					}
				}
				mu.Unlock()
			}
		}
	}()
	return nil
}
