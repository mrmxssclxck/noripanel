//go:build linux

package awg

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// blockedForwardCIDRs are rejected as VPN destinations to prevent LAN/metadata SSRF.
var blockedForwardCIDRs = []string{
	"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
}

type linuxIface struct {
	iface    Interface
	dev      *device.Device
	tunDev   tun.Device
	peerKeys map[string]bool
	wan      string
	subnet   string
}

type linuxRuntime struct {
	mu     sync.Mutex
	ifaces map[int64]*linuxIface
}

// NewRuntime returns an embedded userspace AmneziaWG runtime backed by Linux TUN devices.
func NewRuntime() Runtime {
	return &linuxRuntime{ifaces: map[int64]*linuxIface{}}
}

func keyHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid WireGuard key")
	}
	return hex.EncodeToString(raw), nil
}

func sameBase(a, b Interface) bool {
	return a.Name == b.Name && a.Address == b.Address && a.ListenPort == b.ListenPort &&
		a.MTU == b.MTU && a.PrivateKey == b.PrivateKey && a.Obfuscation == b.Obfuscation
}

func obfuscationUAPI(c InboundConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "jc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\n", c.Jc, c.Jmin, c.Jmax, c.S1, c.S2)
	if c.S3 != 0 {
		fmt.Fprintf(&b, "s3=%d\n", c.S3)
	}
	if c.S4 != 0 {
		fmt.Fprintf(&b, "s4=%d\n", c.S4)
	}
	fmt.Fprintf(&b, "h1=%d\nh2=%d\nh3=%d\nh4=%d\n", c.H1, c.H2, c.H3, c.H4)
	for i, spec := range []string{c.I1, c.I2, c.I3, c.I4, c.I5} {
		if spec != "" {
			fmt.Fprintf(&b, "i%d=%s\n", i+1, spec)
		}
	}
	if c.HeaderProtectionKey != "" {
		if hk, err := keyHex(c.HeaderProtectionKey); err == nil {
			fmt.Fprintf(&b, "header_protection_key=%s\n", hk)
		}
	}
	if c.ContentPaddingAddition != "" {
		fmt.Fprintf(&b, "content_padding_addition=%s\n", c.ContentPaddingAddition)
	}
	if c.RandomTrailers {
		b.WriteString("random_trailers=true\n")
	}
	if c.DisableCookies {
		b.WriteString("disable_cookies=true\n")
	}
	return b.String()
}

func peersUAPI(peers []Peer) (string, error) {
	var b strings.Builder
	for _, p := range peers {
		pub, err := keyHex(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("peer public key: %w", err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pub)
		if p.PresharedKey != "" {
			psk, err := keyHex(p.PresharedKey)
			if err != nil {
				return "", fmt.Errorf("peer preshared key: %w", err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		b.WriteString("replace_allowed_ips=true\n")
		fmt.Fprintf(&b, "allowed_ip=%s\n", p.AllowedIP)
	}
	return b.String(), nil
}

func deviceConfig(iface Interface) (string, error) {
	priv, err := keyHex(iface.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	peers, err := peersUAPI(iface.Peers)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "listen_port=%d\n", iface.ListenPort)
	b.WriteString(obfuscationUAPI(iface.Obfuscation))
	b.WriteString(peers)
	return b.String(), nil
}

func runQuiet(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func setupNetwork(iface Interface) (wan, subnet string, err error) {
	subnet, err = SubnetCIDR(iface.Address)
	if err != nil {
		return "", "", err
	}
	if out, err := runQuiet("ip", "addr", "add", iface.Address, "dev", iface.Name); err != nil {
		return "", "", fmt.Errorf("ip addr add: %v: %s", err, out)
	}
	if out, err := runQuiet("ip", "link", "set", "dev", iface.Name, "mtu", strconv.Itoa(iface.MTU), "up"); err != nil {
		_, _ = runQuiet("ip", "link", "del", "dev", iface.Name)
		return "", "", fmt.Errorf("ip link set up: %v: %s", err, out)
	}
	// Enable IPv4 forwarding (persistent sysctl files are outside the panel's scope).
	if cur, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil && strings.TrimSpace(string(cur)) != "1" {
		_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644)
	}
	if out, err := runQuiet("ip", "-4", "route", "show", "default"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "dev" {
					wan = fields[i+1]
					break
				}
			}
			if wan != "" {
				break
			}
		}
	}
	if wan == "" {
		fmt.Fprintf(os.Stderr, "amneziawg: предупреждение: не найден default route; NAT для %s не настроен\n", iface.Name)
		return "", subnet, nil
	}
	if err := ensureIPTables("-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-o", wan, "-j", "MASQUERADE"); err != nil {
		fmt.Fprintf(os.Stderr, "amneziawg: предупреждение: iptables MASQUERADE: %v\n", err)
	}
	if err := ensureIPTables("-I", "FORWARD", "-i", iface.Name, "-j", "ACCEPT"); err != nil {
		fmt.Fprintf(os.Stderr, "amneziawg: предупреждение: iptables FORWARD in: %v\n", err)
	}
	if err := ensureIPTables("-I", "FORWARD", "-o", iface.Name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"); err != nil {
		fmt.Fprintf(os.Stderr, "amneziawg: предупреждение: iptables FORWARD out: %v\n", err)
	}
	// Prevent VPN clients from reaching private networks and cloud metadata (169.254.169.254).
	for _, cidr := range blockedForwardCIDRs {
		if err := ensureIPTables("-I", "FORWARD", "-i", iface.Name, "-d", cidr, "-j", "REJECT"); err != nil {
			fmt.Fprintf(os.Stderr, "amneziawg: предупреждение: iptables block %s: %v\n", cidr, err)
		}
	}
	return wan, subnet, nil
}

// ensureIPTables adds a rule (-A/-I) if an identical one does not exist yet.
func ensureIPTables(args ...string) error {
	check := make([]string, len(args))
	copy(check, args)
	for i := range check {
		if check[i] == "-A" || check[i] == "-I" {
			check[i] = "-C"
		}
	}
	if _, err := runQuiet("iptables", check...); err == nil {
		return nil
	}
	out, err := runQuiet("iptables", args...)
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func removeIPTables(args ...string) {
	add := make([]string, len(args))
	copy(add, args)
	for i := range add {
		if add[i] == "-A" || add[i] == "-I" {
			add[i] = "-D"
		}
	}
	_, _ = runQuiet("iptables", add...)
}

func (r *linuxRuntime) teardown(li *linuxIface) {
	if li == nil {
		return
	}
	if li.wan != "" && li.subnet != "" {
		removeIPTables("-t", "nat", "-A", "POSTROUTING", "-s", li.subnet, "-o", li.wan, "-j", "MASQUERADE")
		removeIPTables("-I", "FORWARD", "-i", li.iface.Name, "-j", "ACCEPT")
		removeIPTables("-I", "FORWARD", "-o", li.iface.Name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
		for _, cidr := range blockedForwardCIDRs {
			removeIPTables("-I", "FORWARD", "-i", li.iface.Name, "-d", cidr, "-j", "REJECT")
		}
	}
	if li.dev != nil {
		li.dev.Close()
	}
	if li.tunDev != nil {
		_ = li.tunDev.Close()
	}
	_, _ = runQuiet("ip", "link", "del", "dev", li.iface.Name)
}

func (r *linuxRuntime) create(iface Interface) error {
	if iface.Name == "" || len(iface.Name) > 15 {
		return fmt.Errorf("invalid interface name %q", iface.Name)
	}
	if iface.MTU == 0 {
		iface.MTU = DefaultMTU
	}
	if iface.ListenPort < 1 || iface.ListenPort > 65535 {
		return fmt.Errorf("invalid listen port %d", iface.ListenPort)
	}
	tdev, err := tun.CreateTUN(iface.Name, iface.MTU)
	if err != nil {
		return fmt.Errorf("create TUN %s: %w", iface.Name, err)
	}
	logger := device.NewLogger(device.LogLevelError, "("+iface.Name+") ")
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), logger)
	li := &linuxIface{iface: iface, dev: dev, tunDev: tdev, peerKeys: map[string]bool{}}
	ok := false
	defer func() {
		if !ok {
			r.teardown(li)
		}
	}()
	uapi, err := deviceConfig(iface)
	if err != nil {
		return err
	}
	if err := dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("configure AmneziaWG device: %w", err)
	}
	wan, subnet, netErr := setupNetwork(iface)
	if netErr != nil {
		return netErr
	}
	li.wan, li.subnet = wan, subnet
	if err := dev.Up(); err != nil {
		return fmt.Errorf("up AmneziaWG device: %w", err)
	}
	for _, p := range iface.Peers {
		li.peerKeys[p.PublicKey] = true
	}
	r.ifaces[iface.ID] = li
	ok = true
	return nil
}

func (r *linuxRuntime) updatePeers(li *linuxIface, peers []Peer) error {
	want := map[string]Peer{}
	for _, p := range peers {
		want[p.PublicKey] = p
	}
	var b strings.Builder
	for key := range li.peerKeys {
		if _, keep := want[key]; !keep {
			h, err := keyHex(key)
			if err != nil {
				continue
			}
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", h)
		}
	}
	for _, p := range peers {
		pub, err := keyHex(p.PublicKey)
		if err != nil {
			return fmt.Errorf("peer public key: %w", err)
		}
		fmt.Fprintf(&b, "public_key=%s\n", pub)
		if p.PresharedKey != "" {
			psk, err := keyHex(p.PresharedKey)
			if err != nil {
				return fmt.Errorf("peer preshared key: %w", err)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", psk)
		}
		b.WriteString("replace_allowed_ips=true\n")
		fmt.Fprintf(&b, "allowed_ip=%s\n", p.AllowedIP)
	}
	if b.Len() == 0 {
		return nil
	}
	if err := li.dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("update peers: %w", err)
	}
	li.peerKeys = map[string]bool{}
	for k := range want {
		li.peerKeys[k] = true
	}
	li.iface.Peers = peers
	return nil
}

// Apply creates or updates the userspace interface for iface.ID.
// Interface/obfuscation changes recreate the TUN device; peer changes are applied live via UAPI.
func (r *linuxRuntime) Apply(iface Interface) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	li, exists := r.ifaces[iface.ID]
	if exists && sameBase(li.iface, iface) {
		return r.updatePeers(li, iface.Peers)
	}
	if exists {
		r.teardown(li)
		delete(r.ifaces, iface.ID)
	}
	return r.create(iface)
}

func (r *linuxRuntime) Remove(id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if li, ok := r.ifaces[id]; ok {
		r.teardown(li)
		delete(r.ifaces, id)
	}
	return nil
}

func (r *linuxRuntime) Stats() (map[int64]map[string]PeerStats, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[int64]map[string]PeerStats, len(r.ifaces))
	for id, li := range r.ifaces {
		raw, err := li.dev.IpcGet()
		if err != nil {
			continue
		}
		out[id] = parsePeerStats(raw)
	}
	return out, nil
}

func (r *linuxRuntime) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, li := range r.ifaces {
		r.teardown(li)
		delete(r.ifaces, id)
	}
}
