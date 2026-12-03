package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// FirewallResilience provides safety mechanisms for firewall operations
// This module prevents router lockout and enables recovery from bad configurations

const (
	knownGoodSnapshotPath  = "/etc/softrouter/firewall.good.nft"
	watchdogTimeoutSeconds = 60
	deadManSwitchRuleset   = "firewall-deadman.nft"
)

var (
	watchdogActive     bool
	watchdogMutex      sync.Mutex
	watchdogCancelChan chan bool
)

// installDeadManSwitch adds temporary emergency access rules
// These rules ensure SSH and WebUI remain accessible on LAN/loopback during firewall transitions
// They are removed after successful application or on rollback
func installDeadManSwitch(lanInterfaces []string) error {
	log.Println("[RESILIENCE] Installing dead-man switch (emergency access rules)")

	// If lanInterfaces is empty, attempt to load from interface metadata
	if len(lanInterfaces) == 0 {
		metaStore, err := loadInterfaceMetadata()
		if err == nil {
			for iface, meta := range metaStore.Metadata {
				if strings.EqualFold(meta.Label, "LAN") {
					lanInterfaces = append(lanInterfaces, iface)
				}
			}
		}
	}

	var b strings.Builder
	b.WriteString("# Emergency access rules - applied during firewall transitions\n")
	b.WriteString("# These rules ensure management access survives firewall application failures\n\n")
	b.WriteString("table inet deadman {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority -200; policy drop;\n\n")
	b.WriteString("    # Accept loopback traffic\n")
	b.WriteString("    iif lo accept\n\n")
	b.WriteString("    # Accept established connections\n")
	b.WriteString("    ct state established,related accept\n\n")

	// Restrict emergency management access to LAN interfaces and loopback only
	if len(lanInterfaces) > 0 {
		for _, lan := range lanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport 22 accept comment \"Dead-man switch: SSH LAN\"\n", lan))
			b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport 8080 accept comment \"Dead-man switch: WebUI HTTP LAN\"\n", lan))
			b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport 443 accept comment \"Dead-man switch: WebUI HTTPS LAN\"\n", lan))
		}
	} else {
		log.Println("[RESILIENCE] WARNING: No LAN interfaces specified for dead-man switch. WAN access remains blocked.")
	}

	b.WriteString("  }\n")
	b.WriteString("}\n")

	deadManRules := b.String()

	tmpfile, err := os.CreateTemp("", "softrouter-deadman-*.nft")
	if err != nil {
		return fmt.Errorf("failed to create dead-man switch temp file: %w", err)
	}
	defer os.Remove(tmpfile.Name())

	if _, err := tmpfile.WriteString(deadManRules); err != nil {
		return fmt.Errorf("failed to write dead-man switch rules: %w", err)
	}
	if err := tmpfile.Close(); err != nil {
		log.Printf("WARNING: Failed to close dead-man temp file: %v", err)
	}

	// Apply dead-man switch rules
	if err := runPrivileged("nft", "-f", tmpfile.Name()); err != nil {
		return fmt.Errorf("failed to apply dead-man switch: %w", err)
	}

	log.Println("[RESILIENCE] ✓ Dead-man switch installed successfully")
	return nil
}

// removeDeadManSwitch removes the emergency access rules after successful application
func removeDeadManSwitch() error {
	log.Println("[RESILIENCE] Removing dead-man switch (firewall apply succeeded)")

	// Remove the temporary dead-man table
	if err := runPrivileged("nft", "delete", "table", "inet", "deadman"); err != nil {
		// Log but don't fail - the table might not exist if we're recovering from a failed apply
		log.Printf("[RESILIENCE] Note: Could not remove dead-man table (may not exist): %v", err)
	}

	return nil
}

// saveKnownGoodSnapshot saves a verified working firewall configuration to disk
// This snapshot is used for boot-safe fallback and emergency recovery
func saveKnownGoodSnapshot(ruleset string) error {
	log.Println("[RESILIENCE] Saving known-good firewall snapshot")

	// Ensure directory exists
	if err := os.MkdirAll("/etc/softrouter", 0750); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	// Write snapshot
	if err := os.WriteFile(knownGoodSnapshotPath, []byte(ruleset), 0600); err != nil {
		return fmt.Errorf("failed to write known-good snapshot: %w", err)
	}

	log.Printf("[RESILIENCE] ✓ Known-good snapshot saved to %s", knownGoodSnapshotPath)
	return nil
}

// syncToNftablesConf writes the current ruleset to /etc/nftables.conf
// This ensures the nftables.service will restore the correct rules at boot time,
// preventing duplication while maintaining boot-time firewall protection.
func syncToNftablesConf(ruleset string) error {
	log.Println("[RESILIENCE] Syncing ruleset to /etc/nftables.conf for boot persistence")

	const nftablesConfPath = "/etc/nftables.conf"

	// Create backup of existing nftables.conf if it exists
	if exists, err := managedPathExists(nftablesConfPath); err == nil && exists {
		backupPath := nftablesConfPath + ".backup"
		if err := renameManagedPath(nftablesConfPath, backupPath); err != nil {
			log.Printf("[RESILIENCE] Warning: Could not backup existing nftables.conf: %v", err)
		} else {
			log.Printf("[RESILIENCE] Backed up existing nftables.conf to %s", backupPath)
		}
	}

	// Write the new ruleset
	if err := writeRootConfig(nftablesConfPath, []byte(ruleset), 0600); err != nil {
		return fmt.Errorf("failed to write /etc/nftables.conf: %w", err)
	}

	log.Printf("[RESILIENCE] ✓ Ruleset synced to %s", nftablesConfPath)
	log.Println("[RESILIENCE] nftables.service will restore these rules at next boot")
	return nil
}

// loadKnownGoodSnapshot loads the last verified working configuration
func loadKnownGoodSnapshot() (string, error) {
	log.Println("[RESILIENCE] Loading known-good firewall snapshot")

	data, err := os.ReadFile(knownGoodSnapshotPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("no known-good snapshot exists yet")
		}
		return "", fmt.Errorf("failed to read known-good snapshot: %w", err)
	}

	log.Println("[RESILIENCE] ✓ Known-good snapshot loaded")
	return string(data), nil
}

// getBootSafeFallbackRuleset returns a minimal safe ruleset for emergency boot recovery
// This ruleset allows SSH and basic connectivity even if all configs are corrupted
func getBootSafeFallbackRuleset() string {
	// SECURITY: previously `flush ruleset` + `policy accept` on input + SSH from
	// anywhere, i.e. a fully open WAN during recovery. Now: only SoftRouter-owned
	// tables are replaced, input is default-drop, and management is limited to
	// private (RFC1918 / ULA / link-local) sources.
	return ownedTablesResetScript + `
# Boot-safe fallback ruleset (emergency access, LAN/private sources only)
table inet emergency
delete table inet emergency

table inet emergency {
	chain input {
		type filter hook input priority filter; policy drop;

		iif lo accept
		ct state established,related accept
		ct state invalid drop

		ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport { 22, 443, 8080 } accept comment "Emergency management (private sources)"
		ip6 saddr { fc00::/7, fe80::/10 } tcp dport { 22, 443, 8080 } accept comment "Emergency management (private sources)"

		ip protocol icmp accept
		ip6 nexthdr icmpv6 accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
	}
}
`
}

// cancelWatchdog cancels a pending rollback timer without an HTTP request.
// Used when a deliberate security-tightening change (lockdown) must not be
// rolled back to an older, more permissive snapshot.
func cancelWatchdog() {
	watchdogMutex.Lock()
	defer watchdogMutex.Unlock()
	if !watchdogActive {
		return
	}
	select {
	case watchdogCancelChan <- true:
	default:
	}
	watchdogActive = false
}

// startWatchdogTimer initiates a countdown that will rollback firewall changes
// unless the user confirms them via the API
func startWatchdogTimer(rollbackSnapshot string) error {
	watchdogMutex.Lock()
	defer watchdogMutex.Unlock()

	if watchdogActive {
		return fmt.Errorf("watchdog already active")
	}

	watchdogActive = true
	watchdogCancelChan = make(chan bool, 1)

	log.Printf("[RESILIENCE] Starting watchdog timer (%d seconds)", watchdogTimeoutSeconds)

	go func() {
		timer := time.NewTimer(watchdogTimeoutSeconds * time.Second)
		defer timer.Stop()

		select {
		case <-timer.C:
			// Timer expired - rollback required
			// Mark inactive BEFORE rollback so concurrent confirm requests fail correctly
			watchdogMutex.Lock()
			watchdogActive = false
			watchdogMutex.Unlock()

			log.Println("[RESILIENCE] ⚠️  WATCHDOG TIMEOUT - Rolling back firewall changes")

			if err := performRollback(rollbackSnapshot); err != nil {
				log.Printf("[RESILIENCE] CRITICAL: Rollback failed: %v", err)
				// Try emergency fallback
				if err := applyBootSafeFallback(); err != nil {
					log.Printf("[RESILIENCE] CRITICAL: Emergency fallback also failed: %v", err)
				}
			} else {
				log.Println("[RESILIENCE] ✓ Rollback completed successfully")
			}

		case <-watchdogCancelChan:
			// User confirmed - no rollback needed
			log.Println("[RESILIENCE] ✓ Firewall changes confirmed by user")

			watchdogMutex.Lock()
			watchdogActive = false
			watchdogMutex.Unlock()
		}
	}()

	return nil
}

// confirmFirewallChanges is an HTTP handler that confirms firewall changes.
// It cancels the watchdog timer when the user confirms changes are working.
func confirmFirewallChanges(w http.ResponseWriter, r *http.Request) {
	watchdogMutex.Lock()
	defer watchdogMutex.Unlock()

	if !watchdogActive {
		http.Error(w, "No watchdog timer active", http.StatusBadRequest)
		return
	}

	// Cancel the timer safely without close race
	select {
	case watchdogCancelChan <- true:
	default:
	}
	watchdogActive = false

	log.Println("[RESILIENCE] Firewall changes confirmed - watchdog cancelled")

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"confirmed","message":"Firewall changes confirmed successfully"}`))
}

// performRollback restores the previous firewall configuration
func performRollback(snapshot string) error {
	log.Println("[RESILIENCE] Performing firewall rollback")

	if snapshot == "" {
		log.Println("[RESILIENCE] No snapshot available, using known-good config")
		var err error
		snapshot, err = loadKnownGoodSnapshot()
		if err != nil {
			return fmt.Errorf("no rollback snapshot available: %w", err)
		}
	}

	// Write snapshot to temp file
	tmpfile, err := os.CreateTemp("", "softrouter-rollback-*.nft")
	if err != nil {
		return fmt.Errorf("failed to create rollback temp file: %w", err)
	}
	defer os.Remove(tmpfile.Name())

	// Replace (not append to) SoftRouter's own tables; never touch foreign tables.
	if _, err := tmpfile.WriteString(ownedTablesResetScript + "\n" + snapshot); err != nil {
		return fmt.Errorf("failed to write rollback rules: %w", err)
	}
	if err := tmpfile.Close(); err != nil {
		log.Printf("WARNING: Failed to close rollback temp file: %v", err)
	}

	// Apply rollback
	if err := runPrivileged("nft", "-f", tmpfile.Name()); err != nil {
		return fmt.Errorf("failed to apply rollback rules: %w", err)
	}

	log.Println("[RESILIENCE] ✓ Rollback applied successfully")
	return nil
}

// applyBootSafeFallback applies the emergency minimal ruleset
// This is the last resort if all else fails
func applyBootSafeFallback() error {
	log.Println("[RESILIENCE] Applying boot-safe fallback ruleset (EMERGENCY)")

	fallbackRules := getBootSafeFallbackRuleset()

	tmpfile, err := os.CreateTemp("", "softrouter-emergency-*.nft")
	if err != nil {
		return fmt.Errorf("failed to create emergency temp file: %w", err)
	}
	defer os.Remove(tmpfile.Name())

	if _, err := tmpfile.WriteString(fallbackRules); err != nil {
		return fmt.Errorf("failed to write emergency rules: %w", err)
	}
	if err := tmpfile.Close(); err != nil {
		log.Printf("WARNING: Failed to close emergency temp file: %v", err)
	}

	if err := runPrivileged("nft", "-f", tmpfile.Name()); err != nil {
		return fmt.Errorf("failed to apply emergency rules: %w", err)
	}

	log.Println("[RESILIENCE] ✓ Boot-safe fallback applied")
	return nil
}

// isWatchdogActive returns whether the watchdog timer is currently running
func isWatchdogActive() bool {
	watchdogMutex.Lock()
	defer watchdogMutex.Unlock()
	return watchdogActive
}
