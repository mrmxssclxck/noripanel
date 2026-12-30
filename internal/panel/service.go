package panel

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nori/internal/awg"
	"nori/internal/certs"
	"nori/internal/config"
	"nori/internal/cores"
	"nori/internal/models"
	"nori/internal/relay"
	"nori/internal/secret"
	"nori/internal/sshtunnel"
	"nori/internal/xray"
)

var ErrCoreMissing = errors.New("ядро xray не установлено (установите: nori core install xray)")

// Service coordinates the database, cores, certificates and Xray runtime.
type Service struct {
	db          *sql.DB
	cores       *cores.Manager
	sup         *cores.Supervisor
	certs       *certs.Manager
	xrayCfgPath string
	statsListen string
	configDir   string

	mu          sync.Mutex // serializes state mutations and Xray applies
	activeUsers map[int64]bool
	deviceKicks map[int64]time.Time // userID -> time of device-limit kick (cooldown prevents reconnect ping-pong)
	mtgProcs    map[int64]bool      // mtproto inbound IDs with a supervised mtg process
	awgRT       awg.Runtime
	awgRunning  map[int64]bool   // enabled AmneziaWG inbound IDs applied to the runtime
	awgOwners   map[string]int64 // "inboundID|publicKey" -> panel user ID
	awgLastStat map[string]awg.PeerStats
	sbSampler   *sbSampler
	clashSecret string       // per-process secret for the sing-box Clash API on 127.0.0.1
	relayAgent  *relay.Agent // loopback UDP-over-SSH agent for the RU entry relay
	sshCfg      SSHConfig
	sshTun      *sshtunnel.Tunnel

	certMu sync.Mutex // serializes ACME issuance

	collectMu      sync.Mutex
	lastCollectAt  time.Time
	lastCollectErr string

	CollectInterval time.Duration
}

func New(d *sql.DB, binDir, configDir, logDir string) *Service {
	sup := cores.NewSupervisor(logDir)
	// Xray loads geoip.dat/geosite.dat from the core bin directory.
	sup.SetEnv("xray", []string{"XRAY_LOCATION_ASSET=" + binDir})
	clashSecret, _ := secret.Hex(24)
	return &Service{
		clashSecret:     clashSecret,
		db:              d,
		cores:           cores.NewManager(binDir),
		sup:             sup,
		certs:           certs.NewManager(filepath.Join(configDir, "certs")),
		xrayCfgPath:     filepath.Join(configDir, "xray", "config.json"),
		statsListen:     xray.DefaultStatsListen,
		configDir:       configDir,
		activeUsers:     map[int64]bool{},
		deviceKicks:     map[int64]time.Time{},
		mtgProcs:        map[int64]bool{},
		awgRT:           awg.NewRuntime(),
		awgRunning:      map[int64]bool{},
		awgOwners:       map[string]int64{},
		awgLastStat:     map[string]awg.PeerStats{},
		sbSampler:       newSBSampler(),
		CollectInterval: 30 * time.Second,
	}
}

func NewDefault(d *sql.DB) *Service {
	return New(d, config.BinDir(), config.Dir(), config.LogDir())
}

func (s *Service) Close() {
	s.mu.Lock()
	s.stopSSHLocked()
	if s.awgRT != nil {
		s.awgRT.Close()
	}
	if s.relayAgent != nil {
		_ = s.relayAgent.Close()
		s.relayAgent = nil
	}
	s.mu.Unlock()
	s.sup.StopAll()
}

func (s *Service) Supervisor() *cores.Supervisor { return s.sup }
func (s *Service) Manager() *cores.Manager       { return s.cores }
func (s *Service) Certs() *certs.Manager         { return s.certs }

// Start launches Xray (if installed) and background maintenance loops.
func (s *Service) Start(ctx context.Context) {
	if agent, err := relay.StartAgent(relay.DefaultAgentAddr); err != nil {
		fmt.Fprintln(os.Stderr, "предупреждение: UDP-over-SSH relay-agent не запущен:", err)
	} else {
		s.mu.Lock()
		s.relayAgent = agent
		s.mu.Unlock()
	}
	go func() {
		if _, err := os.Stat(s.cores.Path("xray")); err != nil {
			return
		}
		sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if err := s.SyncXray(sctx); err != nil {
			fmt.Fprintln(os.Stderr, "предупреждение: не удалось запустить xray:", err)
		}
	}()
	go s.monitorLoop(ctx)
	go s.telegramLoop(ctx)
	go s.singBoxSampleLoop(ctx)
	go func() {
		// When Xray is installed, SyncXray applies sing-box, mtg and mita as part of its own apply.
		if _, err := os.Stat(s.cores.Path("xray")); err == nil {
			return
		}
		sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if _, err := os.Stat(s.cores.Path("mita")); err == nil {
			if err := s.applyMitaOnStart(sctx); err != nil {
				fmt.Fprintln(os.Stderr, "предупреждение: не удалось запустить mita:", err)
			}
		}
		if _, err := os.Stat(s.cores.Path("mtg")); err == nil {
			if err := s.applyMTGOnStart(sctx); err != nil {
				fmt.Fprintln(os.Stderr, "предупреждение: не удалось запустить mtg:", err)
			}
		}
		if err := s.applyAWGOnStart(sctx); err != nil {
			fmt.Fprintln(os.Stderr, "предупреждение: не удалось применить AmneziaWG:", err)
		}
	}()
}

func (s *Service) monitorLoop(ctx context.Context) {
	interval := s.CollectInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	collect := time.NewTicker(interval)
	defer collect.Stop()
	renew := time.NewTicker(12 * time.Hour)
	defer renew.Stop()
	prevRestarts := s.sup.Status("xray").Restarts
	lastDay := time.Now().Format("2006-01-02")
	for {
		select {
		case <-ctx.Done():
			return
		case <-collect.C:
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			_ = s.CollectOnce(cctx)
			cancel()
			if st := s.sup.Status("xray"); st.Restarts > prevRestarts {
				s.Notify(fmt.Sprintf("Xray перезапущен после падения (перезапусков: %d). Ошибка: %s", st.Restarts, st.LastError))
			}
			prevRestarts = s.sup.Status("xray").Restarts
			if today := time.Now().Format("2006-01-02"); today != lastDay {
				lastDay = today
				s.Notify(s.dailySummary())
			}
		case <-renew.C:
			rctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			_, _ = s.RenewCerts(rctx)
			cancel()
		}
	}
}

func ts(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (s *Service) loadInboundsLocked() ([]models.Inbound, error) {
	rows, err := s.db.Query(`SELECT id, name, protocol, port, enabled, config, traffic_up, traffic_down, created_at, updated_at FROM inbounds ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.Inbound
	for rows.Next() {
		var ib models.Inbound
		var enabled int
		var created, updated string
		if err := rows.Scan(&ib.ID, &ib.Name, &ib.Protocol, &ib.Port, &enabled, &ib.Config, &ib.TrafficUp, &ib.TrafficDown, &created, &updated); err != nil {
			return nil, err
		}
		ib.Enabled = enabled != 0
		ib.CreatedAt, _ = time.Parse(time.RFC3339, created)
		ib.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
		out = append(out, ib)
	}
	return out, rows.Err()
}

func (s *Service) loadInboundLocked(id int64) (*models.Inbound, error) {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			ib := all[i]
			return &ib, nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Service) enabledInboundsLocked() ([]models.Inbound, error) {
	all, err := s.loadInboundsLocked()
	if err != nil {
		return nil, err
	}
	out := make([]models.Inbound, 0, len(all))
	for _, ib := range all {
		if ib.Enabled {
			out = append(out, ib)
		}
	}
	return out, nil
}

func scanUser(sc interface{ Scan(...any) error }) (models.User, error) {
	var u models.User
	var groupID sql.NullInt64
	var expire, resetAt sql.NullString
	var reset, enabled int
	var created, updated string
	err := sc.Scan(&u.ID, &u.Name, &u.UUID, &u.Token, &groupID, &expire,
		&u.TrafficLimit, &u.TrafficUsed, &reset, &u.DeviceLimit, &enabled,
		&u.Password, &u.SSKey, &resetAt, &created, &updated)
	if err != nil {
		return u, err
	}
	if groupID.Valid {
		id := groupID.Int64
		u.GroupID = &id
	}
	if expire.Valid {
		if t, err := time.Parse(time.RFC3339, expire.String); err == nil {
			u.ExpireAt = &t
		}
	}
	if resetAt.Valid {
		if t, err := time.Parse(time.RFC3339, resetAt.String); err == nil {
			u.TrafficResetAt = &t
		}
	}
	u.ResetMonthly = reset != 0
	u.Enabled = enabled != 0
	u.CreatedAt, _ = time.Parse(time.RFC3339, created)
	u.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return u, nil
}

const userCols = `id, name, uuid, token, group_id, expire_at, traffic_limit, traffic_used, reset_monthly, device_limit, enabled, password, ss_key, traffic_reset_at, created_at, updated_at`

func (s *Service) loadUsersLocked() ([]models.User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Service) loadUserLocked(id int64) (*models.User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Service) certFilesLocked() (map[string]xray.CertFiles, error) {
	rows, err := s.db.Query(`SELECT domain, cert_path, key_path FROM certificates ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]xray.CertFiles{}
	for rows.Next() {
		var domain, certPath, keyPath string
		if err := rows.Scan(&domain, &certPath, &keyPath); err != nil {
			return nil, err
		}
		if _, exists := out[domain]; !exists {
			out[domain] = xray.CertFiles{CertPath: certPath, KeyPath: keyPath}
		}
	}
	return out, rows.Err()
}

func (s *Service) buildConfigLocked(now time.Time) ([]byte, error) {
	allInbounds, err := s.loadInboundsLocked()
	if err != nil {
		return nil, err
	}
	inbounds := xrayInbounds(allInbounds)
	users, err := s.loadUsersLocked()
	if err != nil {
		return nil, err
	}
	certMap, err := s.certFilesLocked()
	if err != nil {
		return nil, err
	}
	return xray.BuildConfig(xray.BuildInput{
		Inbounds: inbounds, Users: users, Certs: certMap,
		StatsListen: s.statsListen, Cascade: s.sshCascadeLocked(), BlockPrivateIPs: s.blockPrivateIPsLocked(),
		BlockAds: s.blockAdsLocked(), DirectGeoIP: s.directGeoIPLocked(), Now: now,
	})
}

func runXrayTest(ctx context.Context, bin, cfgPath string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "run", "-test", "-config", cfgPath).CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	if len(msg) > 800 {
		msg = msg[len(msg)-800:]
	}
	if msg == "" {
		return err
	}
	return fmt.Errorf("%w: %s", err, msg)
}

// writeXrayConfigLocked builds, validates and atomically writes the config; the running process is untouched.
func (s *Service) writeXrayConfigLocked(ctx context.Context, now time.Time) error {
	bin := s.cores.Path("xray")
	if _, err := os.Stat(bin); err != nil {
		return ErrCoreMissing
	}
	data, err := s.buildConfigLocked(now)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.xrayCfgPath), 0o700); err != nil {
		return err
	}
	// Xray picks the config format by file extension, so the temp file must end with .json.
	tmp := s.xrayCfgPath + ".tmp.json"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := runXrayTest(ctx, bin, tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("проверка конфига xray: %w", err)
	}
	if err := os.Rename(tmp, s.xrayCfgPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// applyXrayLocked writes validated configs and (re)starts Xray and sing-box with them.
func (s *Service) applyXrayLocked(ctx context.Context) error {
	now := time.Now()
	enabled, err := s.enabledInboundsLocked()
	if err != nil {
		return err
	}
	hasXray := len(xrayInbounds(enabled)) > 0
	if s.cores.Installed("xray") {
		if err := s.writeXrayConfigLocked(ctx, now); err != nil {
			return err
		}
		if err := s.sup.Run("xray", s.cores.Path("xray"), "run", "-config", s.xrayCfgPath); err != nil {
			return err
		}
	} else if hasXray {
		return ErrCoreMissing
	}
	users, err := s.loadUsersLocked()
	if err != nil {
		return err
	}
	active := make(map[int64]bool, len(users))
	for _, u := range users {
		if xray.ActiveUser(u, now) {
			active[u.ID] = true
		}
	}
	s.activeUsers = active
	if err := s.applySingBoxLocked(ctx); err != nil {
		return err
	}
	if err := s.applyMTGLocked(ctx); err != nil {
		return err
	}
	if err := s.applyMitaLocked(ctx); err != nil {
		return err
	}
	return s.applyAWGLocked(ctx)
}

// SyncXray regenerates the configs, validates them with `xray run -test` / `sing-box check` and restarts the cores.
func (s *Service) SyncXray(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyXrayLocked(ctx)
}

func (s *Service) addUserRuntime(ctx context.Context, c *xray.Client, inbounds []models.Inbound, u models.User) error {
	for _, ib := range inbounds {
		if err := c.AddUser(ctx, ib, u); err != nil {
			return fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
	}
	return nil
}

func (s *Service) removeUserRuntime(ctx context.Context, c *xray.Client, inbounds []models.Inbound, u models.User) error {
	for _, ib := range inbounds {
		if err := c.RemoveUser(ctx, xray.InboundTag(ib.ID), xray.Email(u)); err != nil {
			return fmt.Errorf("inbound %d: %w", ib.ID, err)
		}
	}
	return nil
}

// reconcileUserLocked applies a user's active state to the running Xray via HandlerService
// (no restart, other sessions stay alive) and persists the config for future restarts.
func (s *Service) reconcileUserLocked(ctx context.Context, u models.User, now time.Time) error {
	want := xray.ActiveUser(u, now)
	have := s.activeUsers[u.ID]
	changed := want != have
	if changed && s.sup.Status("xray").Running {
		inbounds, err := s.enabledInboundsLocked()
		if err != nil {
			return err
		}
		xrayIBs := xrayInbounds(inbounds)
		if len(xrayIBs) > 0 {
			c, err := xray.NewClient(s.statsListen)
			if err != nil {
				return err
			}
			// A freshly restarted Xray may need a moment before its API port accepts connections.
			for attempt := 0; ; attempt++ {
				if want {
					err = s.addUserRuntime(ctx, c, xrayIBs, u)
				} else {
					err = s.removeUserRuntime(ctx, c, xrayIBs, u)
				}
				if err == nil || attempt >= 2 {
					break
				}
				select {
				case <-ctx.Done():
					c.Close()
					return ctx.Err()
				case <-time.After(300 * time.Millisecond):
				}
			}
			c.Close()
			if err != nil {
				// Example: the first user added to an empty SS-2022 inbound needs a restart to switch it to multi-user mode.
				fmt.Fprintf(os.Stderr, "xray runtime API: %v; перезапуск ядра\n", err)
				return s.applyXrayLocked(ctx)
			}
		}
		if want {
			s.activeUsers[u.ID] = true
		} else {
			delete(s.activeUsers, u.ID)
		}
	} else if changed {
		// Keep the active-user set consistent even when Xray is not running (sing-box/mita/AWG only).
		if want {
			s.activeUsers[u.ID] = true
		} else {
			delete(s.activeUsers, u.ID)
		}
	}
	// sing-box has no runtime user API: user changes restart sing-box only (Xray sessions stay alive).
	if changed && s.hasEnabledSingBoxInboundsLocked() {
		if err := s.applySingBoxLocked(ctx); err != nil {
			return err
		}
	}
	// User changes also restart mita (it reloads users only through its config file).
	if changed && s.hasEnabledMitaInboundsLocked() {
		if err := s.applyMitaLocked(ctx); err != nil {
			return err
		}
	}
	// AmneziaWG peers are updated live via its userspace device API.
	if changed && s.hasEnabledAWGInboundsLocked() {
		if err := s.applyAWGLocked(ctx); err != nil {
			return err
		}
	}
	if _, err := os.Stat(s.cores.Path("xray")); err == nil {
		return s.writeXrayConfigLocked(ctx, now)
	}
	return nil
}

func (s *Service) removeUserRuntimeLocked(ctx context.Context, u models.User) error {
	xrayRunning := s.sup.Status("xray").Running
	if !xrayRunning || !s.activeUsers[u.ID] {
		delete(s.activeUsers, u.ID)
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
		return nil
	}
	inbounds, err := s.enabledInboundsLocked()
	if err != nil {
		return err
	}
	xrayIBs := xrayInbounds(inbounds)
	if len(xrayIBs) > 0 {
		c, err := xray.NewClient(s.statsListen)
		if err != nil {
			return err
		}
		for attempt := 0; ; attempt++ {
			if err = s.removeUserRuntime(ctx, c, xrayIBs, u); err == nil || attempt >= 2 {
				break
			}
			select {
			case <-ctx.Done():
				c.Close()
				return ctx.Err()
			case <-time.After(300 * time.Millisecond):
			}
		}
		c.Close()
		if err != nil {
			delete(s.activeUsers, u.ID)
			return s.applyXrayLocked(ctx)
		}
	}
	delete(s.activeUsers, u.ID)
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
	return nil
}

// XrayStatus summarises the core, runtime and traffic collector state.
type XrayStatus struct {
	Installed        bool       `json:"installed"`
	Version          string     `json:"version"`
	Running          bool       `json:"running"`
	PID              int        `json:"pid"`
	Restarts         int        `json:"restarts"`
	LastError        string     `json:"last_error,omitempty"`
	ActiveUsers      int        `json:"active_users"`
	LastCollectAt    *time.Time `json:"last_collect_at,omitempty"`
	LastCollectError string     `json:"last_collect_error,omitempty"`
}

func (s *Service) XrayStatus() XrayStatus {
	st := s.sup.Status("xray")
	out := XrayStatus{
		Installed: s.cores.Installed("xray"),
		Version:   s.cores.Version("xray"),
		Running:   st.Running,
		PID:       st.PID,
		Restarts:  st.Restarts,
		LastError: st.LastError,
	}
	s.mu.Lock()
	out.ActiveUsers = len(s.activeUsers)
	s.mu.Unlock()
	s.collectMu.Lock()
	if !s.lastCollectAt.IsZero() {
		t := s.lastCollectAt
		out.LastCollectAt = &t
	}
	out.LastCollectError = s.lastCollectErr
	s.collectMu.Unlock()
	return out
}
