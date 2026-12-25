package adapter

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"sbui/panel/internal/config"
	"sbui/panel/internal/protocol"
)

// SingBoxAdapter manages /etc/sing-box/conf/*.json with atomic validation and rollback.
type SingBoxAdapter struct {
	mu      sync.Mutex
	cfg     *config.Config
	checkFn func(confDir string) error // optional override for testing
}

// NewSingBoxAdapter constructs a CoreAdapter for sing-box.
func NewSingBoxAdapter(cfg *config.Config) *SingBoxAdapter {
	return &SingBoxAdapter{cfg: cfg}
}

func (a *SingBoxAdapter) Type() string { return "sing-box" }

func (a *SingBoxAdapter) LogFilePath() string { return a.cfg.LogFile }

// Status returns sing-box running status and version.
func (a *SingBoxAdapter) Status() Status {
	st := Status{CoreType: "sing-box"}
	if a.cfg.MockMode {
		st.Running = true
		st.Version = "mock-1.12.0"
		st.Message = "mock mode"
		return st
	}
	if runtime.GOOS == "linux" {
		if err := exec.Command("pgrep", "-f", a.cfg.CoreBin).Run(); err == nil {
			st.Running = true
		}
	}
	if a.cfg.CoreBin != "" {
		if out, err := exec.Command(a.cfg.CoreBin, "version").Output(); err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) > 0 {
				fields := strings.Fields(lines[0])
				if len(fields) >= 3 {
					st.Version = fields[2]
				} else {
					st.Version = lines[0]
				}
			}
		}
	}
	return st
}

// ListNodes reads all *.json files in ConfDir (shared with CLI `sb`).
func (a *SingBoxAdapter) ListNodes() ([]*protocol.Spec, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(a.cfg.ConfDir, 0o755); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(a.cfg.ConfDir)
	if err != nil {
		return nil, err
	}
	var nodes []*protocol.Spec
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(a.cfg.ConfDir, e.Name()))
		if err != nil {
			continue
		}
		spec, err := protocol.ParseInboundJSON(e.Name(), data)
		if err != nil {
			continue
		}
		nodes = append(nodes, spec)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Port != nodes[j].Port {
			return nodes[i].Port < nodes[j].Port
		}
		return nodes[i].ID < nodes[j].ID
	})
	return nodes, nil
}

// GetNode reads a single node by filename ID.
func (a *SingBoxAdapter) GetNode(id string) (*protocol.Spec, error) {
	id, err := sanitizeID(id)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	data, err := os.ReadFile(filepath.Join(a.cfg.ConfDir, id))
	if err != nil {
		return nil, err
	}
	return protocol.ParseInboundJSON(id, data)
}

// SaveNode stages changes in a temp directory, validates with `sing-box check`,
// and atomically replaces the target file only if validation succeeds.
func (a *SingBoxAdapter) SaveNode(spec *protocol.Spec) (*protocol.Spec, error) {
	if err := protocol.FillDefaults(spec, a.cfg.TLSCert, a.cfg.TLSKey); err != nil {
		return nil, err
	}
	id, err := sanitizeID(spec.ID)
	if err != nil {
		return nil, err
	}
	spec.ID = id

	data, err := protocol.BuildInboundJSON(spec)
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')

	a.mu.Lock()
	defer a.mu.Unlock()

	if err := os.MkdirAll(a.cfg.ConfDir, 0o755); err != nil {
		return nil, err
	}

	// Stage existing configs + new/updated file into a temp dir for atomic validation.
	stageDir, err := os.MkdirTemp("", "sbui-stage-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	if entries, err := os.ReadDir(a.cfg.ConfDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(a.cfg.ConfDir, e.Name()))
			if err == nil {
				_ = os.WriteFile(filepath.Join(stageDir, e.Name()), b, 0o600)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(stageDir, id), data, 0o600); err != nil {
		return nil, err
	}

	if err := a.validateDir(stageDir); err != nil {
		return nil, fmt.Errorf("config validation failed (existing config unchanged): %w", err)
	}

	// Atomic write inside ConfDir (same filesystem) -> rename.
	target := filepath.Join(a.cfg.ConfDir, id)
	tmpFile := target + ".tmp"
	if err := os.WriteFile(tmpFile, data, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpFile, target); err != nil {
		_ = os.Remove(tmpFile)
		return nil, err
	}

	// Best-effort restart after successful save.
	_ = a.restartLocked()
	return spec, nil
}

// DeleteNode removes a node file after verifying ID safety.
func (a *SingBoxAdapter) DeleteNode(id string) error {
	id, err := sanitizeID(id)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	target := filepath.Join(a.cfg.ConfDir, id)
	if err := os.Remove(target); err != nil {
		return err
	}
	_ = a.restartLocked()
	return nil
}

// Validate runs `sing-box check` against the live ConfDir.
func (a *SingBoxAdapter) Validate() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.validateDir(a.cfg.ConfDir)
}

func (a *SingBoxAdapter) validateDir(confDir string) error {
	if a.checkFn != nil {
		return a.checkFn(confDir)
	}
	if a.cfg.MockMode {
		return nil
	}
	if a.cfg.CoreBin == "" {
		return nil
	}
	if _, err := os.Stat(a.cfg.CoreBin); err != nil {
		return nil
	}
	args := []string{"check"}
	if a.cfg.CoreConfig != "" {
		if _, err := os.Stat(a.cfg.CoreConfig); err == nil {
			args = append(args, "-c", a.cfg.CoreConfig)
		}
	}
	args = append(args, "-C", confDir)
	cmd := exec.Command(a.cfg.CoreBin, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// Restart restarts the sing-box service via systemd or OpenRC.
func (a *SingBoxAdapter) Restart() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.restartLocked()
}

func (a *SingBoxAdapter) restartLocked() error {
	if a.cfg.MockMode || runtime.GOOS != "linux" {
		return nil
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		return exec.Command("systemctl", "restart", "sing-box").Run()
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		return exec.Command("rc-service", "sing-box", "restart").Run()
	}
	return nil
}

// TailLog returns the last n lines from the configured log file.
func (a *SingBoxAdapter) TailLog(n int) ([]string, error) {
	if n <= 0 {
		n = 100
	}
	data, err := os.ReadFile(a.cfg.LogFile)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	raw := strings.TrimRight(string(data), "\r\n")
	if raw == "" {
		return []string{}, nil
	}
	lines := strings.Split(raw, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}

func sanitizeID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", fmt.Errorf("empty node id")
	}
	if strings.Contains(id, "/") || strings.Contains(id, "\\") || strings.Contains(id, "..") {
		return "", fmt.Errorf("invalid node id: %q", id)
	}
	if !strings.HasSuffix(id, ".json") {
		id += ".json"
	}
	return id, nil
}
