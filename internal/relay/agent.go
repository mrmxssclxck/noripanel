package relay

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

// DefaultAgentAddr is the localhost UDP-over-SSH agent address used by the panel on the exit VPS.
const DefaultAgentAddr = "127.0.0.1:19090"

// Frame helpers: 2-byte big-endian length followed by the UDP datagram.
func writeFrame(w io.Writer, data []byte) error {
	if len(data) > 65535 {
		return errors.New("datagram too large")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// Agent forwards framed UDP datagrams arriving over local SSH tunnel streams to 127.0.0.1:<port>.
// It must only listen on loopback (the exit server's sshd forwards direct-tcpip channels to it).
type Agent struct {
	ln     net.Listener
	closed chan struct{}
	once   sync.Once
}

// StartAgent starts the loopback UDP-over-SSH agent (default 127.0.0.1:19090).
func StartAgent(listenAddr string) (*Agent, error) {
	if listenAddr == "" {
		listenAddr = DefaultAgentAddr
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	a := &Agent{ln: ln, closed: make(chan struct{})}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go a.handle(conn)
		}
	}()
	return a, nil
}

func (a *Agent) Close() error {
	var err error
	a.once.Do(func() {
		err = a.ln.Close()
		close(a.closed)
	})
	return err
}

func (a *Agent) handle(conn net.Conn) {
	defer conn.Close()
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	upstream, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			pkt, err := readFrame(conn)
			if err != nil {
				return
			}
			if _, err := upstream.Write(pkt); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			n, err := upstream.Read(buf)
			if err != nil {
				return
			}
			if err := writeFrame(conn, buf[:n]); err != nil {
				return
			}
		}
	}()
	<-done
	_ = conn.Close()
	_ = upstream.Close()
	<-done
}
