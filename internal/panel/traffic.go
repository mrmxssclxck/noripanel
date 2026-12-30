package panel

import (
	"context"
	"strings"
	"time"

	"nori/internal/xray"
)

// parseStatName splits names like user>>>u1>>>traffic>>>uplink.
func parseStatName(name string) (kind string, id int64, direction string, ok bool) {
	parts := strings.Split(name, ">>>")
	if len(parts) != 4 || parts[2] != "traffic" {
		return "", 0, "", false
	}
	switch parts[0] {
	case "user":
		id, ok = xray.UserIDFromEmail(parts[1])
		if !ok {
			return "", 0, "", false
		}
		return "user", id, parts[3], true
	case "inbound":
		id, ok = xray.InboundIDFromTag(parts[1])
		if !ok {
			return "", 0, "", false
		}
		return "inbound", id, parts[3], true
	}
	return "", 0, "", false
}

func (s *Service) setCollectResult(err error) {
	s.collectMu.Lock()
	defer s.collectMu.Unlock()
	s.lastCollectAt = time.Now()
	if err != nil {
		s.lastCollectErr = err.Error()
	} else {
		s.lastCollectErr = ""
	}
}

// CollectOnce pulls and resets Xray traffic counters, stores deltas and disables
// users that exceeded their limit or expired (runtime removal, no restart).
func (s *Service) CollectOnce(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if err := s.resetMonthlyLocked(now); err != nil {
		s.setCollectResult(err)
		return err
	}
	xrayRunning := s.sup.Status("xray").Running
	sbRunning := s.sup.Status("sing-box").Running
	if !xrayRunning && !sbRunning && len(s.awgRunning) == 0 {
		return nil
	}
	userUp, userDown := map[int64]int64{}, map[int64]int64{}
	inUp, inDown := map[int64]int64{}, map[int64]int64{}
	var c *xray.Client
	if xrayRunning {
		var err error
		c, err = xray.NewClient(s.statsListen)
		if err != nil {
			s.setCollectResult(err)
			return err
		}
		defer c.Close()
		stats, err := c.QueryStats(ctx, "", true)
		if err != nil {
			s.setCollectResult(err)
			return err
		}
		for _, st := range stats {
			kind, id, direction, ok := parseStatName(st.Name)
			if !ok || st.Value <= 0 {
				continue
			}
			switch kind {
			case "user":
				switch direction {
				case "uplink":
					userUp[id] += st.Value
				case "downlink":
					userDown[id] += st.Value
				}
			case "inbound":
				switch direction {
				case "uplink":
					inUp[id] += st.Value
				case "downlink":
					inDown[id] += st.Value
				}
			}
		}
	}
	var onlineIPs map[int64][]xray.OnlineIP
	if xrayRunning {
		if ips, ierr := c.UserOnlineIPs(ctx); ierr == nil {
			onlineIPs = ips
		}
	}
	// sing-box traffic (TUIC / Hysteria 2) is accumulated by the Clash API sampler.
	sbUp, sbDown := s.sbSampler.drain()
	for id, v := range sbUp {
		userUp[id] += v
	}
	for id, v := range sbDown {
		userDown[id] += v
	}
	// Embedded AmneziaWG peers report cumulative counters via the userspace device UAPI.
	awgUp, awgDown := s.drainAWGTrafficLocked()
	for id, v := range awgUp {
		userUp[id] += v
	}
	for id, v := range awgDown {
		userDown[id] += v
	}

	nowStr := ts(now)
	if len(userUp)+len(userDown) > 0 || len(inUp)+len(inDown) > 0 {
		tx, err := s.db.Begin()
		if err != nil {
			s.setCollectResult(err)
			return err
		}
		for id, up := range userUp {
			down := userDown[id]
			if up+down == 0 {
				continue
			}
			if _, err := tx.Exec(`UPDATE users SET traffic_used = traffic_used + ?, updated_at = ? WHERE id = ?`, up+down, nowStr, id); err != nil {
				tx.Rollback()
				s.setCollectResult(err)
				return err
			}
			if _, err := tx.Exec(`INSERT INTO traffic_logs(user_id, inbound_id, up, down, recorded_at) VALUES(?, NULL, ?, ?, ?)`, id, up, down, nowStr); err != nil {
				tx.Rollback()
				s.setCollectResult(err)
				return err
			}
		}
		for id, up := range inUp {
			down := inDown[id]
			if up+down == 0 {
				continue
			}
			if _, err := tx.Exec(`UPDATE inbounds SET traffic_up = traffic_up + ?, traffic_down = traffic_down + ? WHERE id = ?`, up, down, id); err != nil {
				tx.Rollback()
				s.setCollectResult(err)
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			s.setCollectResult(err)
			return err
		}
	}

	if err := s.enforceDeviceLimitsLocked(ctx, c, onlineIPs, now); err != nil {
		s.setCollectResult(err)
		return err
	}
	if err := s.reconcileActiveUsersLocked(ctx, c, now); err != nil {
		s.setCollectResult(err)
		return err
	}
	s.setCollectResult(nil)
	return nil
}

const deviceKickCooldown = 5 * time.Minute

// enforceDeviceLimitsLocked kicks Xray users whose distinct online IPs exceed device_limit
// and blocks reconnect for deviceKickCooldown. shortcut: Xray only (sing-box users are not limited); stale online-IP entries can delay reconnect.
func (s *Service) enforceDeviceLimitsLocked(ctx context.Context, c *xray.Client, online map[int64][]xray.OnlineIP, now time.Time) error {
	for id, at := range s.deviceKicks {
		if now.Sub(at) >= deviceKickCooldown {
			delete(s.deviceKicks, id)
		}
	}
	if len(online) == 0 || c == nil {
		return nil
	}
	users, err := s.loadUsersLocked()
	if err != nil {
		return err
	}
	inbounds, err := s.enabledInboundsLocked()
	if err != nil {
		return err
	}
	xrayIBs := xrayInbounds(inbounds)
	for _, u := range users {
		if u.DeviceLimit <= 0 || !xray.ActiveUser(u, now) {
			continue
		}
		if _, cooling := s.deviceKicks[u.ID]; cooling {
			continue
		}
		if len(online[u.ID]) <= u.DeviceLimit {
			continue
		}
		if len(xrayIBs) > 0 && s.activeUsers[u.ID] {
			if err := s.removeUserRuntime(ctx, c, xrayIBs, u); err != nil {
				continue
			}
		}
		delete(s.activeUsers, u.ID)
		s.deviceKicks[u.ID] = now
	}
	return nil
}

// resetMonthlyLocked zeroes traffic_used for users with monthly reset when the calendar month changed.
func (s *Service) resetMonthlyLocked(now time.Time) error {
	users, err := s.loadUsersLocked()
	if err != nil {
		return err
	}
	for _, u := range users {
		if !u.ResetMonthly || u.TrafficUsed == 0 {
			continue
		}
		if u.TrafficResetAt != nil && u.TrafficResetAt.Year() == now.Year() && u.TrafficResetAt.Month() == now.Month() {
			continue
		}
		if _, err := s.db.Exec(`UPDATE users SET traffic_used = 0, traffic_reset_at = ?, updated_at = ? WHERE id = ?`, ts(now), ts(now), u.ID); err != nil {
			return err
		}
	}
	return nil
}

// reconcileActiveUsersLocked compares desired activity with the runtime set and
// updates changed users via HandlerService, falling back to a full restart on API errors.
func (s *Service) reconcileActiveUsersLocked(ctx context.Context, c *xray.Client, now time.Time) error {
	users, err := s.loadUsersLocked()
	if err != nil {
		return err
	}
	allInbounds, err := s.enabledInboundsLocked()
	if err != nil {
		return err
	}
	inbounds := xrayInbounds(allInbounds)
	changed := false
	for _, u := range users {
		want := xray.ActiveUser(u, now)
		if want {
			if _, cooling := s.deviceKicks[u.ID]; cooling {
				continue
			}
		}
		have := s.activeUsers[u.ID]
		if want == have {
			continue
		}
		if len(inbounds) > 0 && c != nil {
			var opErr error
			if want {
				opErr = s.addUserRuntime(ctx, c, inbounds, u)
			} else {
				opErr = s.removeUserRuntime(ctx, c, inbounds, u)
			}
			if opErr != nil {
				return s.applyXrayLocked(ctx)
			}
		}
		if want {
			s.activeUsers[u.ID] = true
		} else {
			delete(s.activeUsers, u.ID)
		}
		changed = true
	}
	if changed {
		if s.cores.Installed("xray") {
			if err := s.writeXrayConfigLocked(ctx, now); err != nil {
				return err
			}
		}
		if s.hasEnabledSingBoxInboundsLocked() {
			if err := s.applySingBoxLocked(ctx); err != nil {
				return err
			}
		}
		if s.hasEnabledMitaInboundsLocked() {
			if err := s.applyMitaLocked(ctx); err != nil {
				return err
			}
		}
		if s.hasEnabledAWGInboundsLocked() {
			return s.applyAWGLocked(ctx)
		}
	}
	return nil
}
