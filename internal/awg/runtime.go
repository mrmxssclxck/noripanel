package awg

// Peer is one client peer configured on a server interface.
type Peer struct {
	PublicKey    string
	PresharedKey string
	AllowedIP    string // client tunnel IP with /32
}

// Interface is the runtime configuration of one userspace AmneziaWG interface.
type Interface struct {
	ID          int64
	Name        string // Linux TUN interface name (<= 15 chars)
	Address     string // server CIDR, e.g. 10.66.1.1/24
	ListenPort  int
	MTU         int
	PrivateKey  string
	Obfuscation InboundConfig
	Peers       []Peer
}

// PeerStats are cumulative per-peer byte counters from the userspace device.
type PeerStats struct {
	Rx int64 `json:"rx"`
	Tx int64 `json:"tx"`
}

// Runtime manages embedded userspace AmneziaWG interfaces.
// Implementations: Linux TUN runtime; a no-op stub on other platforms.
type Runtime interface {
	Apply(iface Interface) error
	Remove(id int64) error
	// Stats returns cumulative counters per inbound ID and peer public key.
	Stats() (map[int64]map[string]PeerStats, error)
	Close()
}
