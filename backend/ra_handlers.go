package main

import (
	"fmt"
	"net/http"
)

// RAConfigRequest represents a request to configure Router Advertisement
type RAConfigRequest struct {
	Interface  string   `json:"interface"`
	Enabled    bool     `json:"enabled"`
	Prefix     string   `json:"prefix"`     // e.g., "2001:db8::/64"
	DNSServers []string `json:"dnsServers"` // Optional DNS servers
}

// getRAConfig returns the current RA configuration for all interfaces
func getRAConfig(w http.ResponseWriter, r *http.Request) {
	store, err := loadRADVDConfig()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load RA config", err)
		return
	}

	writeJSON(w, store.Interfaces)
}

// setRAConfig configures Router Advertisement for an interface
func setRAConfig(w http.ResponseWriter, r *http.Request) {
	var req RAConfigRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	// Validate interface name
	if !isValidInterfaceName(req.Interface) {
		respondInvalidRequest(w, "Invalid interface name")
		return
	}

	// If enabled, validate prefix
	if req.Enabled && req.Prefix == "" {
		respondInvalidRequest(w, "Prefix is required when enabling Router Advertisement")
		return
	}

	// Same prefix/DNS validation as the generator (prefix must be an IPv6 /64)
	if err := validateRAConfig(req.Interface, req.Prefix, req.DNSServers); err != nil {
		respondInvalidRequest(w, "Invalid RA config: "+err.Error())
		return
	}

	// Load current config
	store, err := loadRADVDConfig()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to load RA config", err)
		return
	}

	// Update config for this interface
	store.Interfaces[req.Interface] = RADVDConfig{
		Interface:  req.Interface,
		Enabled:    req.Enabled,
		Prefix:     req.Prefix,
		DNSServers: req.DNSServers,
	}

	// Save config
	if err := saveRADVDConfig(store); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to save RA config", err)
		return
	}

	// Regenerate radvd.conf
	if err := generateRADVDConfig(); err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to generate radvd config", err)
		return
	}

	// Check if any interface has RA enabled
	hasEnabledRA := false
	for _, cfg := range store.Interfaces {
		if cfg.Enabled {
			hasEnabledRA = true
			break
		}
	}

	// Manage radvd service based on enabled interfaces
	if hasEnabledRA {
		// Enable and start/reload radvd
		if err := enableRADVDService(); err != nil {
			fmt.Printf("Warning: Failed to enable radvd service: %v\n", err)
		}
		if err := reloadRADVD(); err != nil {
			// Try starting if reload fails
			if startErr := startRADVD(); startErr != nil {
				respondSystemError(w, ErrGenericInternalError, "Failed to start radvd service", startErr)
				return
			}
		}
		fmt.Printf("Router Advertisement %s for interface %s (prefix: %s)\n",
			map[bool]string{true: "enabled", false: "disabled"}[req.Enabled],
			req.Interface, req.Prefix)
	} else {
		// No enabled interfaces, stop radvd
		if err := stopRADVD(); err != nil {
			fmt.Printf("Warning: Failed to stop radvd: %v\n", err)
		}
		fmt.Println("Router Advertisement disabled on all interfaces, stopped radvd")
	}

	writeJSON(w, map[string]string{
		"status":  "success",
		"message": fmt.Sprintf("Router Advertisement configuration applied for %s", req.Interface),
	})
}

// getRAStatus returns the status of the radvd service
func getRAStatus(w http.ResponseWriter, r *http.Request) {
	isRunning, _ := getRADVDStatus()

	writeJSON(w, map[string]interface{}{
		"running": isRunning,
	})
}
