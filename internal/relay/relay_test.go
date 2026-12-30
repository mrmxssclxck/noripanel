package relay

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestRelayTCPAndUDP(t *testing.T) {
	// Exit server accepts on 127.0.0.2:<port>, relay listens on 127.0.0.1:<port>.
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port})
	if err != nil {
		ln.Close()
		t.Skipf("cannot bind UDP %d: %v", port, err)
	}
	defer ln.Close()
	defer udpTarget.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], addr)
		}
	}()

	r, err := Start(Options{ListenHost: "127.0.0.1", TargetHost: "127.0.0.2", Ports: []int{port}})
	if err != nil {
		t.Fatalf("relay.Start: %v", err)
	}
	defer r.Close()

	// TCP echo through the relay.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("hello-tcp")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "hello-tcp" {
		t.Fatalf("tcp echo = %q, %v", buf[:n], err)
	}

	// UDP echo through the relay.
	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := uc.Write([]byte("hello-udp")); err != nil {
		t.Fatal(err)
	}
	n, err = uc.Read(buf)
	if err != nil || string(buf[:n]) != "hello-udp" {
		t.Fatalf("udp echo = %q, %v", buf[:n], err)
	}
}

func TestAgentUDPOverStream(t *testing.T) {
	udpTarget, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	udpPort := udpTarget.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], addr)
		}
	}()
	// Pick a free TCP port for the agent.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	agentAddr := ln.Addr().String()
	ln.Close()
	agent, err := StartAgent(agentAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()

	conn, err := net.DialTimeout("tcp", agentAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var hdr [2]byte
	hdr[0] = byte(udpPort >> 8)
	hdr[1] = byte(udpPort)
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, []byte("agent-udp")); err != nil {
		t.Fatal(err)
	}
	pkt, err := readFrame(conn)
	if err != nil || string(pkt) != "agent-udp" {
		t.Fatalf("agent echo = %q, %v", pkt, err)
	}
}

func TestRelayValidation(t *testing.T) {
	if _, err := Start(Options{TargetHost: "", Ports: []int{443}}); err == nil {
		t.Error("empty target must fail")
	}
	if _, err := Start(Options{TargetHost: "example.com"}); err == nil {
		t.Error("empty ports must fail")
	}
	if _, err := Start(Options{TargetHost: "example.com", Ports: []int{0}}); err == nil {
		t.Error("invalid port must fail")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
