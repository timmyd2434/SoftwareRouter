package main

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestNetworkCheckpointAutoRollbackAndConfirm(t *testing.T) {
	tmpDir := t.TempDir()
	ifPath := filepath.Join(tmpDir, "interfaces_config.json")
	rtPath := filepath.Join(tmpDir, "routes.json")

	origIfPath := netCheckpointInterfacesPath
	origRtPath := netCheckpointRoutesPath
	origTimeout := netCheckpointTimeout
	origApply := applyNetworkSnapshotFn
	t.Cleanup(func() {
		confirmNetworkCheckpoint()
		netCheckpointInterfacesPath = origIfPath
		netCheckpointRoutesPath = origRtPath
		netCheckpointTimeout = origTimeout
		applyNetworkSnapshotFn = origApply
	})

	netCheckpointInterfacesPath = ifPath
	netCheckpointRoutesPath = rtPath
	netCheckpointTimeout = 60 * time.Millisecond

	var appliedCount atomic.Int32
	applyNetworkSnapshotFn = func() {
		appliedCount.Add(1)
	}

	if err := os.WriteFile(ifPath, []byte(`{"state":"good-if"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rtPath, []byte(`{"state":"good-rt"}`), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Start checkpoint, mutate files, and let watchdog auto-rollback
	status, err := startNetworkCheckpoint("test interface edit")
	if err != nil || !status.Pending {
		t.Fatalf("expected pending checkpoint, got %+v err=%v", status, err)
	}
	_ = os.WriteFile(ifPath, []byte(`{"state":"broken-if"}`), 0600)
	_ = os.WriteFile(rtPath, []byte(`{"state":"broken-rt"}`), 0600)

	time.Sleep(150 * time.Millisecond)

	gotIf, _ := os.ReadFile(ifPath)
	gotRt, _ := os.ReadFile(rtPath)
	if string(gotIf) != `{"state":"good-if"}` || string(gotRt) != `{"state":"good-rt"}` {
		t.Fatalf("auto-rollback did not restore files: if=%s rt=%s", gotIf, gotRt)
	}
	if appliedCount.Load() != 1 {
		t.Fatalf("expected applyNetworkSnapshotFn to run once, got %d", appliedCount.Load())
	}

	// 2. Start checkpoint, mutate files, and confirm -> changes stay
	_, err = startNetworkCheckpoint("confirmed edit")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(ifPath, []byte(`{"state":"new-if"}`), 0600)
	confirmNetworkCheckpoint()

	time.Sleep(100 * time.Millisecond)
	gotIf, _ = os.ReadFile(ifPath)
	if string(gotIf) != `{"state":"new-if"}` {
		t.Fatalf("confirmed change was unexpectedly rolled back: %s", gotIf)
	}
}
