package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/vsingh55/rehearseops/services/internal/wire"
)

func TestScrubDeletesInheritedLeaseOnAfterStartFromPoint(t *testing.T) {
	dir := t.TempDir()
	leaseFile := filepath.Join(dir, "lease.json")
	receiptFile := filepath.Join(dir, "scrub-receipt.json")
	if err := os.WriteFile(leaseFile, []byte(`{"token":"rxlease_parent"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	g := newGuestHandler()
	cfgJSON, _ := json.Marshal(scrubConfig{
		ScrubPaths:  []string{leaseFile},
		ReceiptPath: receiptFile,
	})
	if err := g.applyConfigure(wire.ConfigureRequest{
		Config:  string(cfgJSON),
		Machine: "mch_clone001",
		Why:     0,
	}); err != nil {
		t.Fatalf("configure failed: %v", err)
	}

	// HookBeforeCapture must NOT delete the lease file on production!
	if err := g.applyHook(wire.HookBeforeCapture); err != nil {
		t.Fatalf("before-capture hook failed: %v", err)
	}
	if _, err := os.Stat(leaseFile); err != nil {
		t.Fatalf("lease file should still exist after before-capture: %v", err)
	}

	// HookAfterStartFromPoint MUST delete inherited lease & write receipt!
	if err := g.applyHook(wire.HookAfterStartFromPoint); err != nil {
		t.Fatalf("after-start-from-point hook failed: %v", err)
	}
	if _, err := os.Stat(leaseFile); !os.IsNotExist(err) {
		t.Fatalf("lease file should be removed after after-start-from-point, got err=%v", err)
	}
	raw, err := os.ReadFile(receiptFile)
	if err != nil {
		t.Fatalf("receipt missing: %v", err)
	}
	var receipt scrubReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatalf("bad receipt json: %v", err)
	}
	if receipt.Moment != "after-start-from-point" || receipt.RemovedCount != 1 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
}
