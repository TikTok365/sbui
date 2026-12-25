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

// ListNodes reads all *.json files in ConfDir (enabled) and ConfDir/.disabled (disabled).
func (a *SingBoxAdapter) ListNodes() ([]*protocol.Spec, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(a.cfg.ConfDir, 0o755); err != nil {
		return nil, err
	}
	var nodes []*protocol.Spec
	appendFrom := func(dir string, enabled bool) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			spec, err := protocol.ParseInboundJSON(e.Name(), data)
			if err != nil {
				continue
			}
			spec.Enabled = enabled
			nodes = append(nodes, spec)
		}
	}
	appendFrom(a.cfg.ConfDir, true)
	appendFrom(a.disabledDir(), false)
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Port != nodes[j].Port {
			return nodes[i].Port < nodes[j].Port
		}
		return nodes[i].ID < nodes[j].ID
	})
	return nodes, nil
}

// GetNode reads a single node by filename ID (checking enabled dir first, then .disabled).
func (a *SingBoxAdapter) GetNode(id string) (*protocol.Spec, error) {
	id, err := sanitizeID(id)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if data, err := os.ReadFile(filepath.Join(a.cfg.ConfDir, id)); err == nil {
		spec, err := protocol.ParseInboundJSON(id, data)
		if err != nil {
			return nil, err
		}
		spec.Enabled = true
		return spec, nil
	}
	data, err := os.ReadFile(filepath.Join(a.disabledDir(), id))
	if err != nil {
		return nil, err
	}
	spec, err := protocol.ParseInboundJSON(id, data)
	if err != nil {
		return nil, err
	}
	spec.Enabled = false
	return spec, nil
}

// SaveNode stages changes in a temp directory, validates with `sing-box check`,
// and atomically replaces the target file only if validation succeeds.
func (a *SingBoxAdapter) SaveNode(spec *protocol.Spec) (*protocol.Spec, error) {
	return a.SaveNodeWithState(spec, true)
}

// SaveNodeWithState saves a node into ConfDir (enabled=true) or ConfDir/.disabled (enabled=false),
// validating the live configuration with rollback safety.
func (a *SingBoxAdapter) SaveNodeWithState(spec *protocol.Spec, enabled bool) (*protocol.Spec, error) {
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

	activePath := filepath.Join(a.cfg.ConfDir, id)
	disabledPath := filepath.Join(a.disabledDir(), id)

	if !enabled {
		if err := os.MkdirAll(a.disabledDir(), 0o755); err != nil {
			return nil, err
		}
		tmpFile := disabledPath + ".tmp"
		if err := os.WriteFile(tmpFile, data, 0o600); err != nil {
			return nil, err
		}
		if err := os.Rename(tmpFile, disabledPath); err != nil {
			_ = os.Remove(tmpFile)
			return nil, err
		}
		// If it was previously enabled, remove the active file and reload.
		if _, err := os.Stat(activePath); err == nil {
			if err := os.Remove(activePath); err != nil {
				return nil, err
			}
			_ = a.restartLocked()
		}
		spec.Enabled = false
		return spec, nil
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
	tmpFile := activePath + ".tmp"
	if err := os.WriteFile(tmpFile, data, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpFile, activePath); err != nil {
		_ = os.Remove(tmpFile)
		return nil, err
	}
	// If it previously lived in .disabled/, clean up the stale copy.
	_ = os.Remove(disabledPath)

	// Best-effort restart after successful save.
	spec.Enabled = true
	_ = a.restartLocked()
	return spec, nil
}

// DeleteNode removes a node file (enabled or disabled) after verifying ID safety.
func (a *SingBoxAdapter) DeleteNode(id string) error {
	id, err := sanitizeID(id)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	target := filepath.Join(a.cfg.ConfDir, id)
	if err := os.Remove(target); err == nil {
		_ = a.restartLocked()
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	// Fall back to disabled directory.
	disabledTarget := filepath.Join(a.disabledDir(), id)
	if err := os.Remove(disabledTarget); err != nil {
		return err
	}
	return nil
}

// SetNodeEnabled moves a node JSON between ConfDir and ConfDir/.disabled without deleting it,
// validates the resulting live config, rolls back on validation failure, and restarts sing-box.
func (a *SingBoxAdapter) SetNodeEnabled(id string, enabled bool) error {
	id, err := sanitizeID(id)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	activePath := filepath.Join(a.cfg.ConfDir, id)
	disabledPath := filepath.Join(a.disabledDir(), id)

	var src, dst string
	if enabled {
		if _, err := os.Stat(activePath); err == nil {
			return nil // already enabled
		}
		if _, err := os.Stat(disabledPath); err != nil {
			return fmt.Errorf("node not found: %s", id)
		}
		src, dst = disabledPath, activePath
	} else {
		if _, err := os.Stat(disabledPath); err == nil {
			return nil // already disabled
		}
		if _, err := os.Stat(activePath); err != nil {
			return fmt.Errorf("node not found: %s", id)
		}
		if err := os.MkdirAll(a.disabledDir(), 0o755); err != nil {
			return err
		}
		src, dst = activePath, disabledPath
	}

	if err := os.Rename(src, dst); err != nil {
		return err
	}
	if err := a.validateDir(a.cfg.ConfDir); err != nil {
		_ = os.Rename(dst, src) // rollback
		return fmt.Errorf("config validation failed after toggle: %w", err)
	}
	_ = a.restartLocked()
	return nil
}

func (a *SingBoxAdapter) disabledDir() string {
	return filepath.Join(a.cfg.ConfDir, ".disabled")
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
