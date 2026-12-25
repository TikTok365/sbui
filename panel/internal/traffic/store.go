package traffic

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Record holds persisted traffic counters and quota policy for a single node (keyed by tag).
type Record struct {
	Upload          int64 `json:"upload"`
	Download        int64 `json:"download"`
	Total           int64 `json:"total"`
	QuotaBytes      int64 `json:"quota_bytes"`
	ExpireAt        int64 `json:"expire_at,omitempty"`      // Unix seconds; 0 = never expires
	ResetDay        int   `json:"reset_day,omitempty"`      // 1..28; 0 = disabled
	LastResetAt     int64 `json:"last_reset_at,omitempty"`  // Unix seconds
	DisabledByQuota bool   `json:"disabled_by_quota"`
	Fingerprint     string `json:"fingerprint,omitempty"`
	UpdatedAt       int64  `json:"updated_at"`
}

// Summary aggregates traffic across all nodes.
type Summary struct {
	TotalUpload   int64 `json:"total_upload"`
	TotalDownload int64 `json:"total_download"`
	TotalBytes    int64 `json:"total_bytes"`
	QuotaDisabled int   `json:"quota_disabled"`
}

// Store persists per-node traffic records in a JSON file with atomic writes.
type Store struct {
	mu      sync.RWMutex
	path    string
	records map[string]Record
}

// NewStore loads an existing traffic JSON file or initializes an empty store.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:    path,
		records: make(map[string]Record),
	}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read traffic store %s: %w", path, err)
	}
	if len(data) == 0 {
		return s, nil
	}
	var loaded map[string]Record
	if err := json.Unmarshal(data, &loaded); err != nil {
		return nil, fmt.Errorf("parse traffic store %s: %w", path, err)
	}
	if loaded != nil {
		for k, r := range loaded {
			r.Total = r.Upload + r.Download
			s.records[k] = r
		}
	}
	return s, nil
}

// Get returns a copy of the record for key (zero Record if absent).
func (s *Store) Get(key string) Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.records[key]
}

// All returns a snapshot copy of all records.
func (s *Store) All() map[string]Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Record, len(s.records))
	for k, v := range s.records {
		out[k] = v
	}
	return out
}

// Add increments upload/download counters for key and persists atomically.
func (s *Store) Add(key string, uploadDelta, downloadDelta int64, now time.Time) (Record, error) {
	if key == "" || (uploadDelta <= 0 && downloadDelta <= 0) {
		return s.Get(key), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[key]
	if uploadDelta > 0 {
		r.Upload += uploadDelta
	}
	if downloadDelta > 0 {
		r.Download += downloadDelta
	}
	r.Total = r.Upload + r.Download
	r.UpdatedAt = now.Unix()
	s.records[key] = r
	if err := s.saveLocked(); err != nil {
		return r, err
	}
	return r, nil
}

// SetQuota updates quota limit, expiry timestamp, and monthly reset day (0 or 1..28).
func (s *Store) SetQuota(key string, quotaBytes, expireAt int64, resetDay int, now time.Time) (Record, error) {
	if key == "" {
		return Record{}, fmt.Errorf("empty node key")
	}
	if quotaBytes < 0 {
		return Record{}, fmt.Errorf("quota_bytes must be >= 0")
	}
	if expireAt < 0 {
		return Record{}, fmt.Errorf("expire_at must be >= 0")
	}
	if resetDay != 0 && (resetDay < 1 || resetDay > 28) {
		return Record{}, fmt.Errorf("reset_day must be 0 or 1..28")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[key]
	r.QuotaBytes = quotaBytes
	r.ExpireAt = expireAt
	r.ResetDay = resetDay
	r.Total = r.Upload + r.Download
	r.UpdatedAt = now.Unix()
	s.records[key] = r
	if err := s.saveLocked(); err != nil {
		return r, err
	}
	return r, nil
}

// Reset zeroes upload/download/total counters and records LastResetAt.
func (s *Store) Reset(key string, now time.Time) (Record, error) {
	if key == "" {
		return Record{}, fmt.Errorf("empty node key")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[key]
	r.Upload = 0
	r.Download = 0
	r.Total = 0
	r.LastResetAt = now.Unix()
	r.UpdatedAt = now.Unix()
	s.records[key] = r
	if err := s.saveLocked(); err != nil {
		return r, err
	}
	return r, nil
}

// SetDisabledByQuota marks whether the node is currently disabled by quota/expiry policy.
func (s *Store) SetDisabledByQuota(key string, disabled bool, now time.Time) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[key]
	r.DisabledByQuota = disabled
	r.UpdatedAt = now.Unix()
	s.records[key] = r
	if err := s.saveLocked(); err != nil {
		return r, err
	}
	return r, nil
}

// SetFingerprint persists the client-side uTLS fingerprint metadata for a node.
func (s *Store) SetFingerprint(key, fp string, now time.Time) error {
	if key == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[key]
	r.Fingerprint = fp
	r.UpdatedAt = now.Unix()
	s.records[key] = r
	return s.saveLocked()
}

// Delete removes the traffic record for key.
func (s *Store) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[key]; !ok {
		return nil
	}
	delete(s.records, key)
	return s.saveLocked()
}

// Summary computes aggregated traffic totals across all records.
func (s *Store) Summary() Summary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var sum Summary
	for _, r := range s.records {
		sum.TotalUpload += r.Upload
		sum.TotalDownload += r.Download
		sum.TotalBytes += r.Upload + r.Download
		if r.DisabledByQuota {
			sum.QuotaDisabled++
		}
	}
	return sum
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.records, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".traffic-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
