//go:build linux

package awg

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestHandshakeWithGeneratedObfuscation(t *testing.T) {
	for _, proto := range []string{ProtocolAmneziaWG, ProtocolAmneziaWG31} {
		t.Run(proto, func(t *testing.T) {
			cfg, err := BuildInboundConfig(proto, InboundOptions{Address: "10.66.99.1/24"})
			if err != nil {
				t.Fatal(err)
			}
			secret := make([]byte, 32)
			for i := range secret {
				secret[i] = byte(i + 1)
			}
			clientPriv, clientPub, psk, err := DerivePeerKeys(secret, 99, 1)
			if err != nil {
				t.Fatal(err)
			}
			serverPriv, err := keyHex(cfg.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			serverPub, err := keyHex(cfg.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			clientPrivHex, _ := keyHex(clientPriv)
			clientPubHex, _ := keyHex(clientPub)
			pskHex, _ := keyHex(psk)
			srvPort, cliPort := freeUDPPort(t), freeUDPPort(t)
			obf := obfuscationUAPI(cfg)
			serverUAPI := fmt.Sprintf("private_key=%s\nlisten_port=%d\n%spublic_key=%s\npreshared_key=%s\nendpoint=127.0.0.1:%d\nreplace_allowed_ips=true\nallowed_ip=10.66.99.2/32\n",
				serverPriv, srvPort, obf, clientPubHex, pskHex, cliPort)
			clientUAPI := fmt.Sprintf("private_key=%s\nlisten_port=%d\n%spublic_key=%s\npreshared_key=%s\nendpoint=127.0.0.1:%d\nreplace_allowed_ips=true\nallowed_ip=10.66.99.1/32\n",
				clientPrivHex, cliPort, obf, serverPub, pskHex, srvPort)

			mk := func(uapi string) (*tuntest.ChannelTUN, *device.Device) {
				cht := tuntest.NewChannelTUN()
				dev := device.NewDevice(cht.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
				if err := dev.IpcSet(uapi); err != nil {
					t.Fatalf("IpcSet: %v", err)
				}
				if err := dev.Up(); err != nil {
					t.Fatalf("Up: %v", err)
				}
				return cht, dev
			}
			srvTun, srvDev := mk(serverUAPI)
			cliTun, cliDev := mk(clientUAPI)
			defer srvDev.Close()
			defer cliDev.Close()
			src, dst := netip.MustParseAddr("10.66.99.2"), netip.MustParseAddr("10.66.99.1")
			cliTun.Outbound <- tuntest.Ping(dst, src)
			select {
			case got := <-srvTun.Inbound:
				if !bytes.Equal(got, tuntest.Ping(dst, src)) {
					t.Fatal("payload mismatch")
				}
			case <-time.After(8 * time.Second):
				t.Fatal("no handshake/data through obfuscated tunnel")
			}
		})
	}
}
