package panel

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"time"

	"nori/internal/awg"
	"nori/internal/models"
	"nori/internal/xray"
)

func awgInterfaceName(id int64) string {
	return fmt.Sprintf("nori%05d", id)
}

func awgStatKey(inboundID int64, publicKey string) string {
	return strconv.FormatInt(inboundID, 10) + "|" + publicKey
}

func (s *Service) hasEnabledAWGInboundsLocked() bool {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return false
	}
	for _, ib := range all {
		if ib.Enabled && awg.ValidProtocol(ib.Protocol) {
			return true
		}
	}
	return false
}

type awgActiveUser struct {
	user   models.User
	secret []byte
}

func (s *Service) awgActiveUsersLocked(now time.Time) ([]awgActiveUser, error) {
	users, err := s.loadUsersLocked()
	if err != nil {
		return nil, err
	}
	out := make([]awgActiveUser, 0, len(users))
	for _, u := range users {
		if !xray.ActiveUser(u, now) {
			continue
		}
		secret, err := base64.StdEncoding.DecodeString(u.SSKey)
		if err != nil || len(secret) < 32 {
			continue
		}
		out = append(out, awgActiveUser{user: u, secret: secret[:32]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].user.ID < out[j].user.ID })
	return out, nil
}

func awgPeers(cfg awg.InboundConfig, inboundID int64, users []awgActiveUser) ([]awg.Peer, map[string]int64, error) {
	peers := make([]awg.Peer, 0, len(users))
	owners := make(map[string]int64, len(users))
	for _, au := range users {
		ip, err := awg.ClientIP(cfg.Address, au.user.ID)
		if err != nil {
			return nil, nil, err
		}
		_, pub, psk, err := awg.DerivePeerKeys(au.secret, inboundID, au.user.ID)
		if err != nil {
			return nil, nil, err
		}
		peers = append(peers, awg.Peer{PublicKey: pub, PresharedKey: psk, AllowedIP: ip + "/32"})
		owners[awgStatKey(inboundID, pub)] = au.user.ID
	}
	return peers, owners, nil
}

// applyAWGLocked reconciles enabled AmneziaWG / AmneziaWG 3.1 inbounds and active users
// with the embedded userspace runtime (peer changes are applied live without recreating devices).
func (s *Service) applyAWGLocked(ctx context.Context) error {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return err
	}
	now := time.Now()
	var desired []models.Inbound
	for _, ib := range all {
		if ib.Enabled && awg.ValidProtocol(ib.Protocol) {
			desired = append(desired, ib)
		}
	}
	var users []awgActiveUser
	if len(desired) > 0 {
		users, err = s.awgActiveUsersLocked(now)
		if err != nil {
			return err
		}
	}
	wantIDs := map[int64]bool{}
	owners := map[string]int64{}
	for _, ib := range desired {
		wantIDs[ib.ID] = true
		cfg, err := awg.DecodeConfig(ib.Config)
		if err != nil {
			return fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
		if err := awg.ValidateKey(cfg.PrivateKey); err != nil {
			return fmt.Errorf("inbound %d: private key: %w", ib.ID, err)
		}
		peers, peerOwners, err := awgPeers(cfg, ib.ID, users)
		if err != nil {
			return fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
		mtu := cfg.MTU
		if mtu == 0 {
			mtu = awg.DefaultMTU
		}
		iface := awg.Interface{
			ID: ib.ID, Name: awgInterfaceName(ib.ID), Address: cfg.Address, ListenPort: ib.Port,
			MTU: mtu, PrivateKey: cfg.PrivateKey, Obfuscation: cfg, Peers: peers,
		}
		if err := s.awgRT.Apply(iface); err != nil {
			return fmt.Errorf("inbound %d (%s): %w", ib.ID, ib.Name, err)
		}
		s.awgRunning[ib.ID] = true
		for k, v := range peerOwners {
			owners[k] = v
		}
	}
	for id := range s.awgRunning {
		if !wantIDs[id] {
			_ = s.awgRT.Remove(id)
			delete(s.awgRunning, id)
		}
	}
	s.awgOwners = owners
	for key := range s.awgLastStat {
		if _, ok := owners[key]; !ok {
			delete(s.awgLastStat, key)
		}
	}
	return nil
}

func (s *Service) applyAWGOnStart(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyAWGLocked(ctx)
}

// drainAWGTrafficLocked converts cumulative per-peer counters into per-user deltas.
// WireGuard peer rx_bytes are bytes received from the client (upload),
// tx_bytes are bytes sent to the client (download).
func (s *Service) drainAWGTrafficLocked() (map[int64]int64, map[int64]int64) {
	up, down := map[int64]int64{}, map[int64]int64{}
	if len(s.awgRunning) == 0 || s.awgRT == nil {
		return up, down
	}
	stats, err := s.awgRT.Stats()
	if err != nil {
		return up, down
	}
	for id, peers := range stats {
		for pub, st := range peers {
			key := awgStatKey(id, pub)
			owner, ok := s.awgOwners[key]
			if !ok {
				continue
			}
			last := s.awgLastStat[key]
			dRx, dTx := st.Rx-last.Rx, st.Tx-last.Tx
			if dRx < 0 {
				dRx = st.Rx // device recreated and counters restarted from zero
			}
			if dTx < 0 {
				dTx = st.Tx
			}
			if dRx > 0 {
				up[owner] += dRx
			}
			if dTx > 0 {
				down[owner] += dTx
			}
			s.awgLastStat[key] = st
		}
	}
	return up, down
}
