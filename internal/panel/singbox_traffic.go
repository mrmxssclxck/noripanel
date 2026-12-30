package panel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"nori/internal/singbox"
)

type sbConnStat struct {
	userID int64
	total  int64
}

// sbSampler polls sing-box's Clash API /connections and accumulates per-user traffic deltas.
// Per-user outbound chains ("user-u<id>") in the Clash API snapshot identify the user.
// shortcut: the tail (up to one poll interval) of a connection closed between polls is not counted.
type sbSampler struct {
	mu          sync.Mutex
	pendingUp   map[int64]int64
	pendingDown map[int64]int64
	seen        map[string]sbConnStat
	seenUp      map[string]int64
	seenDown    map[string]int64
	client      *http.Client
}

func newSBSampler() *sbSampler {
	return &sbSampler{
		pendingUp:   map[int64]int64{},
		pendingDown: map[int64]int64{},
		seen:        map[string]sbConnStat{},
		seenUp:      map[string]int64{},
		seenDown:    map[string]int64{},
		client:      &http.Client{Timeout: 4 * time.Second},
	}
}

type sbClashConnections struct {
	Connections []struct {
		ID       string   `json:"id"`
		Upload   int64    `json:"upload"`
		Download int64    `json:"download"`
		Chains   []string `json:"chains"`
	} `json:"connections"`
}

func sbUserFromChains(chains []string) (int64, bool) {
	for _, tag := range chains {
		if id, ok := singbox.UserIDFromTag(tag); ok {
			return id, true
		}
	}
	return 0, false
}

// sample fetches one /connections snapshot and converts counter changes since the previous snapshot into deltas.
func (s *sbSampler) sample(ctx context.Context, controllerAddr, secret string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+controllerAddr+"/connections", nil)
	if err != nil {
		return err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	var snapshot sbClashConnections
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	present := make(map[string]bool, len(snapshot.Connections))
	for _, c := range snapshot.Connections {
		userID, ok := sbUserFromChains(c.Chains)
		if !ok || c.ID == "" {
			continue
		}
		present[c.ID] = true
		prev, exists := s.seen[c.ID]
		if !exists || prev.userID != userID {
			s.seen[c.ID] = sbConnStat{userID: userID, total: c.Upload + c.Download}
			s.seenUp[c.ID] = c.Upload
			s.seenDown[c.ID] = c.Download
			continue
		}
		if c.Upload > s.seenUp[c.ID] {
			s.pendingUp[userID] += c.Upload - s.seenUp[c.ID]
		}
		if c.Download > s.seenDown[c.ID] {
			s.pendingDown[userID] += c.Download - s.seenDown[c.ID]
		}
		s.seenUp[c.ID] = c.Upload
		s.seenDown[c.ID] = c.Download
		s.seen[c.ID] = sbConnStat{userID: userID, total: c.Upload + c.Download}
	}
	for id := range s.seen {
		if !present[id] {
			delete(s.seen, id)
			delete(s.seenUp, id)
			delete(s.seenDown, id)
		}
	}
	return nil
}

// drain returns accumulated traffic deltas and resets the counters.
func (s *sbSampler) drain() (up, down map[int64]int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	up, down = s.pendingUp, s.pendingDown
	s.pendingUp = map[int64]int64{}
	s.pendingDown = map[int64]int64{}
	return up, down
}

func (s *Service) singBoxSampleLoop(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.sup.Status("sing-box").Running {
				continue
			}
			cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			_ = s.sbSampler.sample(cctx, singBoxClashListen, s.clashSecret)
			cancel()
		}
	}
}
