package adapter

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"sbui/panel/internal/config"
	"sbui/panel/internal/protocol"
)

func TestSingBoxAdapterAtomicRollback(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "access.log")
	cfg := &config.Config{
		ConfDir:  dir,
		LogFile:  logFile,
		TLSCert:  "/tmp/self.crt",
		TLSKey:   "/tmp/self.key",
		MockMode: true,
	}
	a := NewSingBoxAdapter(cfg)

	// Save valid node
	spec, err := a.SaveNode(&protocol.Spec{Protocol: protocol.ProtoHysteria2, Port: 8443})
	if err != nil {
		t.Fatalf("SaveNode: %v", err)
	}
	origBytes, err := os.ReadFile(filepath.Join(dir, spec.ID))
	if err != nil {
		t.Fatalf("node file missing: %v", err)
	}

	// Simulate check failure on update; existing file must stay untouched.
	a.checkFn = func(confDir string) error {
		return errors.New("simulated sing-box check failure")
	}
	_, err = a.SaveNode(&protocol.Spec{ID: spec.ID, Protocol: protocol.ProtoHysteria2, Port: 9999})
	if err == nil {
		t.Fatalf("expected error on failed validation")
	}
	afterBytes, _ := os.ReadFile(filepath.Join(dir, spec.ID))
	if string(afterBytes) != string(origBytes) {
		t.Fatalf("existing config was modified despite failed check")
	}

	// Clear failing check and verify ListNodes & DeleteNode.
	a.checkFn = nil
	nodes, err := a.ListNodes()
	if err != nil || len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d (err=%v)", len(nodes), err)
	}
	if err := a.DeleteNode(spec.ID); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	nodes, _ = a.ListNodes()
	if len(nodes) != 0 {
		t.Fatalf("expected 0 nodes after delete, got %d", len(nodes))
	}

	// Reject path traversal
	if err := a.DeleteNode("../evil.json"); err == nil {
		t.Fatalf("expected error on path traversal id")
	}
}

func TestSingBoxAdapterSetNodeEnabled(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		ConfDir:  dir,
		TLSCert:  "/tmp/self.crt",
		TLSKey:   "/tmp/self.key",
		MockMode: true,
	}
	a := NewSingBoxAdapter(cfg)
	spec, err := a.SaveNode(&protocol.Spec{Protocol: protocol.ProtoHysteria2, Port: 8444})
	if err != nil {
		t.Fatalf("SaveNode: %v", err)
	}

	// Disable moves file into .disabled/ without deleting it.
	if err := a.SetNodeEnabled(spec.ID, false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".disabled", spec.ID)); err != nil {
		t.Fatalf("expected file in .disabled: %v", err)
	}
	nodes, _ := a.ListNodes()
	if len(nodes) != 1 || nodes[0].Enabled {
		t.Fatalf("expected 1 disabled node, got %+v", nodes)
	}

	// Simulated check failure rolls back enable.
	a.checkFn = func(confDir string) error { return errors.New("boom") }
	if err := a.SetNodeEnabled(spec.ID, true); err == nil {
		t.Fatal("expected rollback error")
	}
	if _, err := os.Stat(filepath.Join(dir, ".disabled", spec.ID)); err != nil {
		t.Fatalf("file should have rolled back to .disabled: %v", err)
	}

	// Clear error -> re-enable succeeds.
	a.checkFn = nil
	if err := a.SetNodeEnabled(spec.ID, true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	nodes, _ = a.ListNodes()
	if len(nodes) != 1 || !nodes[0].Enabled {
		t.Fatalf("expected 1 enabled node, got %+v", nodes)
	}
}

func TestSingBoxAdapterSaveNodeDisabled(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		ConfDir:  dir,
		TLSCert:  "/tmp/self.crt",
		TLSKey:   "/tmp/self.key",
		MockMode: true,
	}
	a := NewSingBoxAdapter(cfg)

	spec, err := a.SaveNodeWithState(&protocol.Spec{
		Protocol: protocol.ProtoVLESSReality,
		Port:     4432,
		Tag:      "disabled-create",
		Listen:   "0.0.0.0",
	}, false)
	if err != nil {
		t.Fatalf("SaveNodeWithState disabled: %v", err)
	}
	if spec.Enabled {
		t.Fatalf("expected spec.Enabled=false")
	}
	if _, err := os.Stat(filepath.Join(dir, ".disabled", spec.ID)); err != nil {
		t.Fatalf("expected file in .disabled/: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, spec.ID)); !os.IsNotExist(err) {
		t.Fatalf("did not expect file in active conf dir")
	}

	// Update while enabling moves file to active dir and cleans .disabled/
	updated, err := a.SaveNodeWithState(&protocol.Spec{
		ID:       spec.ID,
		Protocol: protocol.ProtoVLESSReality,
		Port:     4433,
		Tag:      "disabled-create",
		Listen:   "0.0.0.0",
	}, true)
	if err != nil {
		t.Fatalf("SaveNodeWithState enable: %v", err)
	}
	if !updated.Enabled {
		t.Fatalf("expected updated.Enabled=true")
	}
	if _, err := os.Stat(filepath.Join(dir, spec.ID)); err != nil {
		t.Fatalf("expected file in active conf dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".disabled", spec.ID)); !os.IsNotExist(err) {
		t.Fatalf("expected stale file removed from .disabled/")
	}
}
