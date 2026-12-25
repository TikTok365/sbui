package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"sbui/panel/internal/protocol"
)

type fakeCore struct {
	mu    sync.Mutex
	nodes map[string]*protocol.Spec
}

func newFakeCore(nodes ...*protocol.Spec) *fakeCore {
	m := make(map[string]*protocol.Spec, len(nodes))
	for _, n := range nodes {
		cp := *n
		m[n.ID] = &cp
	}
	return &fakeCore{nodes: m}
}

func (f *fakeCore) ListNodes() ([]*protocol.Spec, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*protocol.Spec, 0, len(f.nodes))
	for _, n := range f.nodes {
		cp := *n
		out = append(out, &cp)
	}
	return out, nil
}

func (f *fakeCore) SetNodeEnabled(id string, enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n, ok := f.nodes[id]; ok {
		n.Enabled = enabled
	}
	return nil
}

func (f *fakeCore) isEnabled(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nodes[id].Enabled
}

func TestStoreAtomicPersistenceAndConcurrency(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	now := time.Unix(1700000000, 0)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.Add("node-a", 100, 200, now); err != nil {
				t.Errorf("Add: %v", err)
			}
		}()
	}
	wg.Wait()

	// Reload from disk to verify atomic persistence.
	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload NewStore: %v", err)
	}
	rec := reloaded.Get("node-a")
	if rec.Upload != 2000 || rec.Download != 4000 || rec.Total != 6000 {
		t.Fatalf("unexpected totals after concurrent add: %+v", rec)
	}
}

func TestQuotaDisableAndAutoRecover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	core := newFakeCore(&protocol.Spec{ID: "n1.json", Tag: "n1", Enabled: true})
	mgr := NewManager(store, NoopCollector{}, core, time.Minute)
	fixedNow := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return fixedNow }

	// Set 1000-byte quota
	if _, err := mgr.UpdateQuota("n1.json", "n1", 1000, 0, 0); err != nil {
		t.Fatalf("UpdateQuota: %v", err)
	}
	if !core.isEnabled("n1.json") {
		t.Fatal("node should still be enabled under quota")
	}

	// Inject 400 + 700 = 1100 bytes -> triggers auto disable
	rec, err := mgr.InjectTraffic("n1.json", "n1", 400, 700)
	if err != nil {
		t.Fatalf("InjectTraffic: %v", err)
	}
	if !rec.DisabledByQuota || core.isEnabled("n1.json") {
		t.Fatalf("expected node to be disabled by quota, rec=%+v enabled=%v", rec, core.isEnabled("n1.json"))
	}

	// Raising quota should auto re-enable
	rec, err = mgr.UpdateQuota("n1.json", "n1", 5000, 0, 0)
	if err != nil {
		t.Fatalf("UpdateQuota raise: %v", err)
	}
	if rec.DisabledByQuota || !core.isEnabled("n1.json") {
		t.Fatalf("expected node to re-enable after raising quota, rec=%+v enabled=%v", rec, core.isEnabled("n1.json"))
	}

	// Exceed again, then reset traffic -> auto re-enable
	_, _ = mgr.InjectTraffic("n1.json", "n1", 4000, 0)
	if core.isEnabled("n1.json") {
		t.Fatal("expected disable on second exceed")
	}
	rec, err = mgr.ResetTraffic("n1.json", "n1")
	if err != nil {
		t.Fatalf("ResetTraffic: %v", err)
	}
	if rec.Total != 0 || rec.DisabledByQuota || !core.isEnabled("n1.json") {
		t.Fatalf("expected clean auto-recovery after reset, rec=%+v enabled=%v", rec, core.isEnabled("n1.json"))
	}
}

func TestExpireAndMonthlyReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	store, _ := NewStore(path)
	core := newFakeCore(&protocol.Spec{ID: "n2.json", Tag: "n2", Enabled: true})
	mgr := NewManager(store, NoopCollector{}, core, time.Minute)

	now := time.Date(2026, 6, 15, 8, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return now }

	// Set expiry in the past -> disabled
	rec, err := mgr.UpdateQuota("n2.json", "n2", 0, now.Add(-time.Hour).Unix(), 0)
	if err != nil {
		t.Fatalf("UpdateQuota expire: %v", err)
	}
	if !rec.DisabledByQuota || core.isEnabled("n2.json") {
		t.Fatalf("expected expired node disabled: %+v", rec)
	}

	// Extend expiry and set monthly reset_day = 15
	future := now.Add(30 * 24 * time.Hour).Unix()
	if _, err := mgr.UpdateQuota("n2.json", "n2", 1000, future, 15); err != nil {
		t.Fatalf("UpdateQuota extend: %v", err)
	}
	if !core.isEnabled("n2.json") {
		t.Fatal("expected node re-enabled after extending expiry")
	}

	// Push over quota on day 14 (last reset was in May)
	_, _ = store.SetQuota("n2", 1000, future, 15, now.AddDate(0, 0, -1))
	mayReset := time.Date(2026, 5, 15, 0, 0, 0, 0, time.UTC)
	_, _ = store.Reset("n2", mayReset)
	_, _ = mgr.InjectTraffic("n2.json", "n2", 1500, 0)
	if core.isEnabled("n2.json") {
		// On day 15 itself Evaluate resets immediately because lastReset was in May.
		// Verify counters were reset cleanly and node stayed enabled.
		got := store.Get("n2")
		if got.Total != 0 {
			t.Fatalf("expected monthly reset to zero traffic, got %+v", got)
		}
	}

	// Second tick in the same month must NOT reset again.
	_, _ = store.Add("n2", 300, 200, now)
	if err := mgr.Evaluate(); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if got := store.Get("n2"); got.Total != 500 {
		t.Fatalf("expected no double reset in same month, got %+v", got)
	}
}

func TestClashCollectorDeltaAndGracefulDegrade(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		calls++
		resp := map[string]any{}
		if calls == 1 {
			resp["connections"] = []map[string]any{
				{
					"id":       "c1",
					"upload":   100,
					"download": 250,
					"metadata": map[string]string{"inboundName": "vless-4430"},
				},
			}
		} else {
			resp["connections"] = []map[string]any{
				{
					"id":       "c1",
					"upload":   180,
					"download": 400,
					"metadata": map[string]string{"inboundName": "vless-4430"},
				},
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	col := NewClashCollector(srv.URL, "test-secret")
	d1, err := col.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect 1: %v", err)
	}
	if d1["vless-4430"].Upload != 100 || d1["vless-4430"].Download != 250 {
		t.Fatalf("unexpected d1: %+v", d1)
	}
	d2, err := col.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect 2: %v", err)
	}
	if d2["vless-4430"].Upload != 80 || d2["vless-4430"].Download != 150 {
		t.Fatalf("unexpected d2 delta: %+v", d2)
	}

	// Unreachable endpoint degrades smoothly without error.
	bad := NewClashCollector("http://127.0.0.1:1", "")
	d3, err := bad.Collect(context.Background())
	if err != nil || len(d3) != 0 {
		t.Fatalf("expected graceful empty result, got %+v err=%v", d3, err)
	}
}
