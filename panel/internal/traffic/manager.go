package traffic

import (
	"context"
	"log"
	"sync"
	"time"

	"sbui/panel/internal/protocol"
)

// NodeController is the minimal adapter surface needed by the quota engine.
type NodeController interface {
	ListNodes() ([]*protocol.Spec, error)
	SetNodeEnabled(id string, enabled bool) error
}

// Manager coordinates periodic traffic collection, quota enforcement, expiry checks,
// and monthly auto-resets.
type Manager struct {
	mu        sync.Mutex
	store     *Store
	collector Collector
	core      NodeController
	interval  time.Duration
	nowFn     func() time.Time
}

// NewManager creates a traffic Manager. If interval <= 0, defaults to 30 seconds.
func NewManager(store *Store, collector Collector, core NodeController, interval time.Duration) *Manager {
	if collector == nil {
		collector = NoopCollector{}
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &Manager{
		store:     store,
		collector: collector,
		core:      core,
		interval:  interval,
		nowFn:     time.Now,
	}
}

// Store exposes the underlying persistent store.
func (m *Manager) Store() *Store {
	return m.store
}

// Start runs periodic collection and quota evaluation until ctx is canceled.
func (m *Manager) Start(ctx context.Context) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.Tick(ctx); err != nil {
				log.Printf("traffic tick error: %v", err)
			}
		}
	}
}

// Tick collects deltas once and evaluates quota/expiry/reset rules for all nodes.
func (m *Manager) Tick(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowFn()
	if deltas, err := m.collector.Collect(ctx); err == nil {
		for tag, s := range deltas {
			if _, err := m.store.Add(tag, s.Upload, s.Download, now); err != nil {
				log.Printf("traffic store add %s: %v", tag, err)
			}
		}
	}
	return m.evaluateLocked(now)
}

// Evaluate runs quota, expiry, and monthly reset checks without polling the collector.
func (m *Manager) Evaluate() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.evaluateLocked(m.nowFn())
}

func (m *Manager) evaluateLocked(now time.Time) error {
	if m.core == nil {
		return nil
	}
	nodes, err := m.core.ListNodes()
	if err != nil {
		return err
	}
	for _, n := range nodes {
		if err := m.evaluateNodeLocked(n.ID, n.Tag, n.Enabled, now); err != nil {
			log.Printf("traffic evaluate %s (%s): %v", n.Tag, n.ID, err)
		}
	}
	return nil
}

func (m *Manager) evaluateNodeLocked(nodeID, nodeTag string, currentlyEnabled bool, now time.Time) error {
	rec := m.store.Get(nodeTag)

	// Monthly reset check (day 1..28).
	if shouldMonthlyReset(rec, now) {
		var err error
		rec, err = m.store.Reset(nodeTag, now)
		if err != nil {
			return err
		}
	}

	exceeded := isQuotaExceeded(rec, now)

	if exceeded && !rec.DisabledByQuota {
		if _, err := m.store.SetDisabledByQuota(nodeTag, true, now); err != nil {
			return err
		}
		if currentlyEnabled {
			if err := m.core.SetNodeEnabled(nodeID, false); err != nil {
				return err
			}
		}
	} else if !exceeded && rec.DisabledByQuota {
		if _, err := m.store.SetDisabledByQuota(nodeTag, false, now); err != nil {
			return err
		}
		if !currentlyEnabled {
			if err := m.core.SetNodeEnabled(nodeID, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResetTraffic clears upload/download counters for a node and re-enables it if it was
// disabled by quota and is not expired.
func (m *Manager) ResetTraffic(nodeID, nodeTag string) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	if _, err := m.store.Reset(nodeTag, now); err != nil {
		return Record{}, err
	}
	if m.core != nil {
		enabled := m.isNodeEnabled(nodeID)
		if err := m.evaluateNodeLocked(nodeID, nodeTag, enabled, now); err != nil {
			return m.store.Get(nodeTag), err
		}
	}
	return m.store.Get(nodeTag), nil
}

// UpdateQuota updates a node's quota settings and immediately enforces or lifts suspension.
func (m *Manager) UpdateQuota(nodeID, nodeTag string, quotaBytes, expireAt int64, resetDay int) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	if _, err := m.store.SetQuota(nodeTag, quotaBytes, expireAt, resetDay, now); err != nil {
		return Record{}, err
	}
	if m.core != nil {
		enabled := m.isNodeEnabled(nodeID)
		if err := m.evaluateNodeLocked(nodeID, nodeTag, enabled, now); err != nil {
			return m.store.Get(nodeTag), err
		}
	}
	return m.store.Get(nodeTag), nil
}

// InjectTraffic manually adds traffic bytes (for admin adjustment / testing) and enforces quota.
func (m *Manager) InjectTraffic(nodeID, nodeTag string, uploadDelta, downloadDelta int64) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	if _, err := m.store.Add(nodeTag, uploadDelta, downloadDelta, now); err != nil {
		return Record{}, err
	}
	if m.core != nil {
		enabled := m.isNodeEnabled(nodeID)
		if err := m.evaluateNodeLocked(nodeID, nodeTag, enabled, now); err != nil {
			return m.store.Get(nodeTag), err
		}
	}
	return m.store.Get(nodeTag), nil
}

// ClearManualDisable clears disabled_by_quota flag when an admin manually re-enables a node.
func (m *Manager) ClearQuotaFlag(nodeTag string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.store.Get(nodeTag)
	if !rec.DisabledByQuota {
		return nil
	}
	_, err := m.store.SetDisabledByQuota(nodeTag, false, m.nowFn())
	return err
}

func (m *Manager) isNodeEnabled(nodeID string) bool {
	if m.core == nil {
		return true
	}
	nodes, err := m.core.ListNodes()
	if err != nil {
		return true
	}
	for _, n := range nodes {
		if n.ID == nodeID {
			return n.Enabled
		}
	}
	return true
}

func isQuotaExceeded(rec Record, now time.Time) bool {
	if rec.QuotaBytes > 0 && (rec.Upload+rec.Download) >= rec.QuotaBytes {
		return true
	}
	if rec.ExpireAt > 0 && now.Unix() >= rec.ExpireAt {
		return true
	}
	return false
}

func shouldMonthlyReset(rec Record, now time.Time) bool {
	if rec.ResetDay < 1 || rec.ResetDay > 28 {
		return false
	}
	if now.Day() != rec.ResetDay {
		return false
	}
	if rec.LastResetAt == 0 {
		return true
	}
	last := time.Unix(rec.LastResetAt, 0).In(now.Location())
	return last.Year() != now.Year() || last.Month() != now.Month()
}
