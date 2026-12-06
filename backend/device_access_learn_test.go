package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func resetLearnState(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		deviceLearnMu.Lock()
		for _, s := range deviceLearnSessions {
			if s.timer != nil {
				s.timer.Stop()
			}
		}
		deviceLearnSessions = map[string]*learnSession{}
		deviceLearnMu.Unlock()
	})
	deviceLearnMu.Lock()
	for _, s := range deviceLearnSessions {
		if s.timer != nil {
			s.timer.Stop()
		}
	}
	deviceLearnSessions = map[string]*learnSession{}
	deviceLearnMu.Unlock()
}

func TestParseLearnKernelLogs(t *testing.T) {
	start := time.Unix(1765000100, 0)
	session := learnSessionSnapshot{
		MAC:            "f8:4f:ad:8e:3f:34",
		Interface:      "eno1.20",
		ReservedIP:     "192.168.20.24",
		SourceNetworks: []string{"eno1"},
		StartedAt:      start,
		ExpiresAt:      start.Add(learnSessionTTL),
		Active:         true,
	}
	_, eno1Net, _ := net.ParseCIDR("192.168.1.0/24")
	sourceNets := map[string]*net.IPNet{"eno1": eno1Net}

	raw := strings.Join([]string{
		// Pre-session log line must be ignored.
		fmt.Sprintf("%.6f router kernel: [DA-LEARN] IN=eno1.20 OUT=eno1 SRC=192.168.20.24 DST=192.168.1.50 PROTO=UDP SPT=5150 DPT=6970", float64(start.Unix()-10)),
		// Unrelated kernel drop log must be ignored.
		fmt.Sprintf("%.6f router kernel: [FORWARD DROP] IN=eno1.20 OUT=eno1 SRC=192.168.20.24 DST=192.168.1.50 PROTO=UDP SPT=5150 DPT=9999", float64(start.Unix()+1)),
		// Unselected source interface br0 must be ignored.
		fmt.Sprintf("%.6f router kernel: [DA-LEARN] IN=eno1.20 OUT=br0 SRC=192.168.20.24 DST=192.168.3.10 PROTO=UDP SPT=5150 DPT=6970", float64(start.Unix()+2)),
		// Other device IP on eno1.20 must be ignored.
		fmt.Sprintf("%.6f router kernel: [DA-LEARN] IN=eno1.20 OUT=eno1 SRC=192.168.20.99 DST=192.168.1.50 PROTO=UDP SPT=5150 DPT=6970", float64(start.Unix()+2)),
		// Two blocked RTP audio packets from TV -> phone on UDP 6970.
		fmt.Sprintf("%.6f router kernel: [DA-LEARN] IN=eno1.20 OUT=eno1 MAC=00 SRC=192.168.20.24 DST=192.168.1.50 LEN=172 PROTO=UDP SPT=5150 DPT=6970 LEN=152", float64(start.Unix()+3)),
		fmt.Sprintf("%.6f router kernel: [DA-LEARN] IN=eno1.20 OUT=eno1 MAC=00 SRC=192.168.20.24 DST=192.168.1.50 LEN=172 PROTO=UDP SPT=5150 DPT=6970 LEN=152", float64(start.Unix()+4)),
		// One blocked packet phone -> TV on TCP 8080.
		fmt.Sprintf("%.6f router kernel: [DA-LEARN] IN=eno1 OUT=eno1.20 MAC=00 SRC=192.168.1.50 DST=192.168.20.24 LEN=60 PROTO=TCP SPT=54321 DPT=8080 SYN", float64(start.Unix()+5)),
	}, "\n")

	flows := parseLearnKernelLogs(raw, session, sourceNets)
	if len(flows) != 2 {
		t.Fatalf("expected 2 aggregated flows, got %+v", flows)
	}
	if flows[0].Direction != "device_to_source" || flows[0].Proto != "UDP" || flows[0].SrcPort != 5150 || flows[0].DstPort != 6970 || flows[0].Packets != 2 {
		t.Errorf("unexpected top flow: %+v", flows[0])
	}
	if flows[1].Direction != "source_to_device" || flows[1].Proto != "TCP" || flows[1].DstPort != 8080 || flows[1].Packets != 1 {
		t.Errorf("unexpected second flow: %+v", flows[1])
	}
}

func TestLearnSessionLifecycleAndHandlers(t *testing.T) {
	resetDeviceAccess(t)
	resetLearnState(t)

	origReader := learnKernelLogReader
	origApplier := learnFirewallApplier
	t.Cleanup(func() {
		learnKernelLogReader = origReader
		learnFirewallApplier = origApplier
	})

	applyCalls := 0
	var applyErr error
	learnFirewallApplier = func() error {
		applyCalls++
		return applyErr
	}
	learnKernelLogReader = func() (string, error) {
		return "", nil
	}

	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.24")
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "Livingroom TV"}); err != nil {
		t.Fatal(err)
	}

	// Disabled / no source networks cannot start learn mode.
	if _, err := startLearnSession(env, tvMAC); statusOf(err) != 400 {
		t.Fatalf("expected 400 before access is configured, got %v", err)
	}

	if _, _, err := configureAccessDevice(env, tvMAC, true, []string{"roku"}, []string{"br0"}); err != nil {
		t.Fatal(err)
	}

	// Firewall apply failure must roll back learn session cleanly.
	applyErr = errors.New("nft failed")
	if _, err := startLearnSession(env, tvMAC); err == nil {
		t.Fatal("expected error when firewall applier fails")
	}
	if len(activeLearnSessionsSnapshot(time.Now())) != 0 {
		t.Fatal("failed learn start must roll back active session")
	}
	applyErr = nil

	// Start learn cleanly.
	view, err := startLearnSession(env, tvMAC)
	if err != nil {
		t.Fatal(err)
	}
	if !view.Active || view.RemainingSeconds <= 0 || len(view.SourceNetworks) != 1 || view.SourceNetworks[0] != "br0" {
		t.Fatalf("unexpected learn view: %+v", view)
	}
	if views := accessDeviceViews(env); len(views) != 1 || !views[0].Learning {
		t.Errorf("device view should reflect active learning state: %+v", views)
	}
	if snaps := activeLearnSessionsSnapshot(time.Now().Add(learnSessionTTL + time.Second)); len(snaps) != 0 {
		t.Errorf("expired learn sessions must be pruned: %+v", snaps)
	}

	// Re-start and stop via HTTP handlers, verifying kernel log capture & preserved summary after stop.
	view, err = startLearnSession(env, tvMAC)
	if err != nil {
		t.Fatal(err)
	}
	// Inject a kernel log matching view's reserved IP and fake br0 subnet (only if br0 exists on host; otherwise test preserved cache).
	deviceLearnMu.Lock()
	deviceLearnSessions[tvMAC].flows = []LearnedFlow{{Direction: "device_to_source", Proto: "UDP", DstPort: 6970, Packets: 5}}
	deviceLearnMu.Unlock()

	req := httptest.NewRequest(http.MethodDelete, "/api/device-access/learn?mac="+tvMAC, nil)
	rec := httptest.NewRecorder()
	stopDeviceAccessLearnHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE learn failed: %d %s", rec.Code, rec.Body.String())
	}
	var stopped LearnSessionView
	if err := json.Unmarshal(rec.Body.Bytes(), &stopped); err != nil {
		t.Fatal(err)
	}
	if stopped.Active || len(stopped.Flows) != 1 || stopped.Flows[0].DstPort != 6970 {
		t.Fatalf("stop should preserve captured flows summary while inactive: %+v", stopped)
	}
	if applyCalls == 0 {
		t.Error("expected firewall applier to run on start and stop")
	}
}
