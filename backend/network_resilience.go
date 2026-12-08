package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
)

const defaultNetworkWatchdogTimeout = 60 * time.Second

// NetworkCheckpointStatus describes an active commit-confirm rollback window.
type NetworkCheckpointStatus struct {
	Pending          bool   `json:"pending"`
	Description      string `json:"description,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	SecondsRemaining int    `json:"seconds_remaining"`
}

type networkSnapshot struct {
	interfacesData   []byte
	interfacesExists bool
	routesData       []byte
	routesExists     bool
}

var (
	netCheckpointMu             sync.Mutex
	netCheckpointActive         bool
	netCheckpointDesc           string
	netCheckpointExpiresAt      time.Time
	netCheckpointTimer          *time.Timer
	netCheckpointSnap           networkSnapshot
	netCheckpointInterfacesPath = interfacesConfigPath
	netCheckpointRoutesPath     = routesConfigPath
	netCheckpointTimeout        = defaultNetworkWatchdogTimeout
	applyNetworkSnapshotFn      = defaultApplyNetworkSnapshot
)

func defaultApplyNetworkSnapshot() {
	if err := loadInterfacesConfig(); err != nil {
		log.Printf("[RESILIENCE] Failed to reload interfaces config on rollback: %v", err)
	} else {
		applyInterfacesConfig()
	}
	loadRoutes()
	applyRoutes()
}

func captureNetworkSnapshot() (networkSnapshot, error) {
	var snap networkSnapshot
	if data, err := os.ReadFile(netCheckpointInterfacesPath); err == nil {
		snap.interfacesData = data
		snap.interfacesExists = true
	} else if !os.IsNotExist(err) {
		return snap, err
	}

	if data, err := os.ReadFile(netCheckpointRoutesPath); err == nil {
		snap.routesData = data
		snap.routesExists = true
	} else if !os.IsNotExist(err) {
		return snap, err
	}
	return snap, nil
}

func restoreNetworkSnapshotLocked(snap networkSnapshot) {
	if snap.interfacesExists {
		if err := os.WriteFile(netCheckpointInterfacesPath, snap.interfacesData, 0600); err != nil {
			log.Printf("[RESILIENCE] Failed to restore interfaces snapshot: %v", err)
		}
	}
	if snap.routesExists {
		if err := os.WriteFile(netCheckpointRoutesPath, snap.routesData, 0600); err != nil {
			log.Printf("[RESILIENCE] Failed to restore routes snapshot: %v", err)
		}
	}
	applyNetworkSnapshotFn()
}

func startNetworkCheckpoint(description string) (NetworkCheckpointStatus, error) {
	snap, err := captureNetworkSnapshot()
	if err != nil {
		return NetworkCheckpointStatus{}, err
	}

	netCheckpointMu.Lock()
	defer netCheckpointMu.Unlock()

	if netCheckpointTimer != nil {
		netCheckpointTimer.Stop()
	}
	netCheckpointSnap = snap
	netCheckpointDesc = description
	netCheckpointActive = true
	netCheckpointExpiresAt = time.Now().Add(netCheckpointTimeout)

	netCheckpointTimer = time.AfterFunc(netCheckpointTimeout, func() {
		netCheckpointMu.Lock()
		if !netCheckpointActive {
			netCheckpointMu.Unlock()
			return
		}
		snapCopy := netCheckpointSnap
		desc := netCheckpointDesc
		netCheckpointActive = false
		netCheckpointTimer = nil
		netCheckpointDesc = ""
		netCheckpointMu.Unlock()

		log.Printf("[RESILIENCE] Network checkpoint (%s) timed out — rolling back!", desc)
		restoreNetworkSnapshotLocked(snapCopy)
	})

	return getNetworkCheckpointStatusLocked(), nil
}

func confirmNetworkCheckpoint() NetworkCheckpointStatus {
	netCheckpointMu.Lock()
	defer netCheckpointMu.Unlock()

	if netCheckpointTimer != nil {
		netCheckpointTimer.Stop()
		netCheckpointTimer = nil
	}
	netCheckpointActive = false
	netCheckpointDesc = ""
	return NetworkCheckpointStatus{Pending: false}
}

func rollbackNetworkCheckpointNow() NetworkCheckpointStatus {
	netCheckpointMu.Lock()
	if !netCheckpointActive {
		netCheckpointMu.Unlock()
		return NetworkCheckpointStatus{Pending: false}
	}
	if netCheckpointTimer != nil {
		netCheckpointTimer.Stop()
		netCheckpointTimer = nil
	}
	snapCopy := netCheckpointSnap
	desc := netCheckpointDesc
	netCheckpointActive = false
	netCheckpointDesc = ""
	netCheckpointMu.Unlock()

	log.Printf("[RESILIENCE] Manual rollback triggered for network checkpoint (%s)", desc)
	restoreNetworkSnapshotLocked(snapCopy)
	return NetworkCheckpointStatus{Pending: false}
}

func getNetworkCheckpointStatusLocked() NetworkCheckpointStatus {
	if !netCheckpointActive {
		return NetworkCheckpointStatus{Pending: false}
	}
	rem := int(time.Until(netCheckpointExpiresAt).Seconds())
	if rem < 0 {
		rem = 0
	}
	return NetworkCheckpointStatus{
		Pending:          true,
		Description:      netCheckpointDesc,
		ExpiresAt:        netCheckpointExpiresAt.UTC().Format(time.RFC3339),
		SecondsRemaining: rem,
	}
}

func getNetworkCheckpointHandler(w http.ResponseWriter, r *http.Request) {
	netCheckpointMu.Lock()
	status := getNetworkCheckpointStatusLocked()
	netCheckpointMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, status)
}

func createNetworkCheckpointHandler(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
	if body.Description == "" {
		body.Description = "Network configuration change"
	}

	status, err := startNetworkCheckpoint(body.Description)
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to create network rollback checkpoint", err)
		return
	}
	logAuditEvent(getUsernameFromToken(r), "network.checkpoint", body.Description, "", getClientIP(r), true)

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, status)
}

func confirmNetworkCheckpointHandler(w http.ResponseWriter, r *http.Request) {
	status := confirmNetworkCheckpoint()
	logAuditEvent(getUsernameFromToken(r), "network.confirm", "checkpoint", "", getClientIP(r), true)

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, status)
}

func rollbackNetworkCheckpointHandler(w http.ResponseWriter, r *http.Request) {
	status := rollbackNetworkCheckpointNow()
	logAuditEvent(getUsernameFromToken(r), "network.rollback", "checkpoint", "", getClientIP(r), true)

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, status)
}
