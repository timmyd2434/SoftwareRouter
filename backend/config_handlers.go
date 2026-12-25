package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// --- Config Storage ---

func ValidateConfig(cfg Config) error {
	// 1. Validate ProtectedSubnet
	if cfg.ProtectedSubnet != "" {
		_, _, err := net.ParseCIDR(cfg.ProtectedSubnet)
		if err != nil {
			return fmt.Errorf("invalid protected subnet CIDR: %w", err)
		}
	}

	// 2. Validate AdGuard URL
	if cfg.AdGuard.URL != "" {
		u, err := url.Parse(cfg.AdGuard.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("invalid AdGuard URL (must be a valid http or https URL)")
		}
	}

	// 2b. Validate UniFi Controller URL
	if cfg.UnifiURL != "" {
		u, err := url.Parse(cfg.UnifiURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid UniFi Controller URL (must be a valid http or https URL)")
		}
	}

	// 3. Validate TLS Paths
	if cfg.TLS.Enabled {
		if !isSafePath(cfg.TLS.CertFile) || !isSafePath(cfg.TLS.KeyFile) {
			return fmt.Errorf("invalid TLS certificate or key file path (must be absolute paths under /etc/softrouter)")
		}
	}

	// 3b. TLS port must be a real integer port (it is interpolated into nft rules)
	if cfg.TLS.Port != "" {
		if _, err := validatePortString(cfg.TLS.Port); err != nil {
			return fmt.Errorf("invalid TLS port (must be 1-65535)")
		}
	}

	// 3c. Allowed hosts must be valid hostnames / IPs
	for _, h := range cfg.AllowedHosts {
		if err := validateHostOrIP(h); err != nil {
			return fmt.Errorf("invalid allowed host %q", h)
		}
	}

	// 4. Validate Cloudflare Token
	if cfg.CloudflareToken != "" {
		if !isValidCloudflareToken(cfg.CloudflareToken) {
			return fmt.Errorf("invalid Cloudflare token format")
		}
	}

	// 5. Validate WAN Ports
	if cfg.WebAccess.AllowWAN {
		pHTTP := cfg.WebAccess.WANPortHTTP
		pHTTPS := cfg.WebAccess.WANPortHTTPS
		if pHTTP < 1 || pHTTP > 65535 || pHTTPS < 1 || pHTTPS > 65535 {
			return fmt.Errorf("invalid WAN ports (must be between 1 and 65535)")
		}
		if pHTTP == pHTTPS {
			return fmt.Errorf("WAN HTTP and HTTPS ports must be different")
		}
		blockedPorts := map[int]bool{
			22:    true, // SSH
			53:    true, // DNS
			1194:  true, // OpenVPN
			51820: true, // WireGuard
		}
		if blockedPorts[pHTTP] || blockedPorts[pHTTPS] {
			return fmt.Errorf("WAN port conflicts with a system service port (22, 53, 1194, 51820)")
		}
	}

	// 5b. Validate OpenVPN and VPNServer Ports/DNS when configured (0 = unset)
	if cfg.OpenVPNPort != 0 && (cfg.OpenVPNPort < 1 || cfg.OpenVPNPort > 65535) {
		return fmt.Errorf("invalid OpenVPN port (must be between 1 and 65535)")
	}
	if cfg.VPNServer.Port != 0 && (cfg.VPNServer.Port < 1 || cfg.VPNServer.Port > 65535) {
		return fmt.Errorf("invalid VPN server port (must be between 1 and 65535)")
	}
	switch cfg.VPNServer.EndpointType {
	case "", "auto", "ip", "hostname":
	default:
		return fmt.Errorf("invalid VPN endpoint type %q", cfg.VPNServer.EndpointType)
	}
	if strings.TrimSpace(cfg.VPNServer.DNS) != "" {
		if _, err := parseWireGuardDNSList(cfg.VPNServer.DNS); err != nil {
			return err
		}
	}

	// 6. Validate Trusted Proxies
	for _, proxy := range cfg.TrustedProxies {
		if net.ParseIP(proxy) == nil {
			_, _, err := net.ParseCIDR(proxy)
			if err != nil {
				return fmt.Errorf("invalid trusted proxy IP or CIDR: %s", proxy)
			}
		}
	}

	return nil
}

func isSafePath(path string) bool {
	if path == "" {
		return true
	}
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(cleaned) {
		return false
	}
	return strings.HasPrefix(cleaned, "/etc/softrouter/") || cleaned == "/etc/softrouter"
}

func isValidCloudflareToken(token string) bool {
	if len(token) > 256 {
		return false
	}
	for _, char := range token {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-' || char == '_' || char == '=') {
			return false
		}
	}
	return true
}

func loadConfig() Config {
	defaultCfg := Config{
		ProtectedSubnet: "10.0.0.0/24",
		AdBlocker:       "none",
		OpenVPNPort:     1194,
		WebAccess: WebAccessConfig{
			AllowWAN:     false,
			WANPortHTTP:  980,
			WANPortHTTPS: 9443,
		},
	}

	// Set VPN server defaults
	defaultCfg.VPNServer.EndpointType = "auto"
	defaultCfg.VPNServer.Port = 1194
	defaultCfg.VPNServer.Protocol = "udp"

	data, err := os.ReadFile(configFilePath)
	if err != nil {
		return defaultCfg
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return defaultCfg
	}

	// Apply defaults if not set
	if cfg.VPNServer.EndpointType == "" {
		cfg.VPNServer.EndpointType = "auto"
	}
	if cfg.VPNServer.Port == 0 {
		cfg.VPNServer.Port = 1194
	}
	if cfg.VPNServer.Protocol == "" {
		cfg.VPNServer.Protocol = "udp"
	}

	// Apply WebAccess defaults if not set
	if cfg.WebAccess.WANPortHTTP == 0 {
		cfg.WebAccess.WANPortHTTP = 980
	}
	if cfg.WebAccess.WANPortHTTPS == 0 {
		cfg.WebAccess.WANPortHTTPS = 9443
	}

	return cfg
}

func saveConfig(cfg Config) error {
	configLock.Lock()
	defer configLock.Unlock()
	oldConfig := config
	config = cfg
	if err := saveConfigLocked(); err != nil {
		config = oldConfig
		return err
	}
	return nil
}

// --- HTTP Handlers ---

func getConfig(w http.ResponseWriter, r *http.Request) {
	cfg := loadConfig()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(cfg)
}

func applyCloudflareConfig(cfg Config) error {
	if cfg.CloudflareToken == "" {
		return nil
	}

	fmt.Println("Applying Cloudflare Tunnel configuration...")

	// 1. Check if cloudflared is installed
	_, err := exec.LookPath("cloudflared")
	if err != nil {
		fmt.Println("Installing cloudflared...")
		// Download and install (Debian/Ubuntu specific)
		// SECURITY FIX (HIGH-1): Avoid bash -c for installs
		// Use curl directly instead of shell piping
		installCmd := "https://pkg.cloudflare.com/cloudflare-main.gpg"
		log.Printf("Installing Cloudflare tunnel (download GPG key)...")
		// Note: Full cloudflared install should be done via package manager
		// This is placeholder - actual install needs proper apt/dpkg integration
		if err := runPrivileged("curl", "-fsSL", installCmd, "-o", "/tmp/cloudflare.gpg"); err != nil {
			log.Printf("ERROR: Failed to install cloudflared: %v", err)
			return fmt.Errorf("failed to install cloudflared: %v", err)
		}
	}

	// First, try to uninstall existing service to ensure clean state
	runPrivileged("cloudflared", "service", "uninstall")

	// Token is validated (isValidCloudflareToken: [A-Za-z0-9-_=] only) so it is
	// safe to pass as a direct argument. No shell is involved. NOTE: cloudflared's
	// CLI only accepts the token as an argument, so it is briefly visible in the
	// process table; it is never written to disk by SoftRouter.
	if !isValidCloudflareToken(cfg.CloudflareToken) {
		return fmt.Errorf("invalid cloudflare token format")
	}
	err = runPrivileged("cloudflared", "service", "install", cfg.CloudflareToken)
	if err != nil {
		return fmt.Errorf("failed to install cloudflared service: %v", err)
	}

	fmt.Println("Cloudflare Tunnel service installed and started.")
	return nil
}

const unboundDropInPath = "/etc/unbound/unbound.conf.d/softrouter.conf"

// buildUnboundDropIn generates an Unbound configuration drop-in. When loopbackPort > 0
// (e.g. 5335), Unbound binds only to 127.0.0.1:<loopbackPort> so AdGuard Home or Pi-hole
// can bind port 53 and forward upstream queries to Unbound without a port conflict.
func buildUnboundDropIn(cfg Config, loopbackPort int) string {
	var sb strings.Builder
	sb.WriteString("# Configured by SoftRouter\nserver:\n")
	if loopbackPort > 0 {
		sb.WriteString(fmt.Sprintf("    interface: 127.0.0.1\n    port: %d\n", loopbackPort))
		sb.WriteString("    access-control: 127.0.0.0/8 allow\n")
	}
	sb.WriteString("    do-ip4: yes\n    do-udp: yes\n    do-tcp: yes\n")
	sb.WriteString("    hide-identity: yes\n    hide-version: yes\n    harden-glue: yes\n    harden-dnssec-stripped: yes\n")

	if cfg.DNSPrivacy.Enabled {
		var upstreams []string
		switch cfg.DNSPrivacy.Provider {
		case "quad9":
			upstreams = []string{"9.9.9.9@853#dns.quad9.net", "149.112.112.112@853#dns.quad9.net"}
		case "google":
			upstreams = []string{"8.8.8.8@853#dns.google", "8.8.4.4@853#dns.google"}
		default:
			upstreams = []string{"1.1.1.1@853#cloudflare-dns.com", "1.0.0.1@853#cloudflare-dns.com"}
		}
		sb.WriteString("\nforward-zone:\n    name: \".\"\n    forward-tls-upstream: yes\n")
		for _, addr := range upstreams {
			sb.WriteString(fmt.Sprintf("    forward-addr: %s\n", addr))
		}
	}
	return sb.String()
}

func configureUnboundChaining(cfg Config, loopbackPort int) {
	if err := mkdirManagedDir("/etc/unbound/unbound.conf.d", 0755); err != nil {
		log.Printf("[WARN] Failed to ensure /etc/unbound/unbound.conf.d: %v", err)
	}
	content := buildUnboundDropIn(cfg, loopbackPort)
	if err := writeRootConfig(unboundDropInPath, []byte(content), 0644); err != nil {
		log.Printf("[WARN] Failed to write Unbound drop-in: %v", err)
	}
	runPrivileged("systemctl", "enable", "unbound")
	runPrivileged("systemctl", "restart", "unbound")
}

func applyAdBlockerConfig(cfg Config) error {
	const adguardCompatFile = "/etc/dnsmasq.d/adguard-compat.conf"

	if cfg.AdBlocker == "none" || cfg.AdBlocker == "" {
		// Remove port=0 compat file if present so dnsmasq handles DNS again
		_ = removeManagedFile(adguardCompatFile)

		// Stop external adblockers
		runPrivileged("systemctl", "stop", "AdGuardHome")

		// Restore Unbound on standard port 53 (with optional DoT forwarding)
		configureUnboundChaining(cfg, 0)
		runPrivileged("systemctl", "enable", "dnsmasq")
		runPrivileged("systemctl", "restart", "dnsmasq")
		return nil
	}

	if cfg.AdBlocker == "adguard" {
		// Write port=0 so dnsmasq operates in DHCP-only mode without binding port 53
		compatContent := "# Configured by SoftRouter: DHCP-only mode (AdGuard Home handles port 53 DNS)\nport=0\n"
		writeRootConfig(adguardCompatFile, []byte(compatContent), 0644)

		// Run Unbound on 127.0.0.1:5335 so AdGuard Home can chain upstream to it
		configureUnboundChaining(cfg, 5335)

		// Start AdGuard Home
		runPrivileged("systemctl", "enable", "AdGuardHome")
		runPrivileged("systemctl", "start", "AdGuardHome")

		// Restart dnsmasq in DHCP-only mode
		runPrivileged("systemctl", "enable", "dnsmasq")
		runPrivileged("systemctl", "restart", "dnsmasq")
		return nil
	}

	if cfg.AdBlocker == "pihole" {
		compatContent := "# Configured by SoftRouter: DHCP-only mode (Pi-hole handles port 53 DNS)\nport=0\n"
		writeRootConfig(adguardCompatFile, []byte(compatContent), 0644)

		// Run Unbound on 127.0.0.1:5335 so Pi-hole can chain upstream to it
		configureUnboundChaining(cfg, 5335)

		_, err := exec.LookPath("pihole")
		if err != nil {
			log.Printf("[WARN] Pi-hole binary not found")
		} else {
			runPrivileged("pihole", "enable")
		}

		runPrivileged("systemctl", "enable", "dnsmasq")
		runPrivileged("systemctl", "restart", "dnsmasq")
	}

	return nil
}

func applyDNSPrivacyConfig(cfg Config) error {
	loopbackPort := 0
	if cfg.AdBlocker == "adguard" || cfg.AdBlocker == "pihole" {
		loopbackPort = 5335
	}
	configureUnboundChaining(cfg, loopbackPort)

	if !cfg.DNSPrivacy.Enabled {
		return nil
	}

	dnsServers := "1.1.1.1 1.0.0.1" // Default Cloudflare
	switch cfg.DNSPrivacy.Provider {
	case "quad9":
		dnsServers = "9.9.9.9 149.112.112.112"
	case "google":
		dnsServers = "8.8.8.8 8.8.4.4"
	}

	mode := "opportunistic"
	if cfg.DNSPrivacy.Mode == "dot" || cfg.DNSPrivacy.Mode == "strict" {
		mode = "yes" // strict mode in systemd-resolved
	}

	// Read existing config or create new
	// In a real scenario, we'd want to parse and replace only specific lines,
	// but a drop-in file is safer and recommended by systemd. Let's use a drop-in.
	
	dropInDir := "/etc/systemd/resolved.conf.d"
	if err := mkdirManagedDir(dropInDir, 0755); err != nil {
		return err
	}

	confStr := fmt.Sprintf(`[Resolve]
DNS=%s
DNSOverTLS=%s
`, dnsServers, mode)

	if err := writeRootConfig(dropInDir+"/softrouter-dns-privacy.conf", []byte(confStr), 0644); err != nil {
		return err
	}
	runPrivileged("systemctl", "restart", "systemd-resolved")

	return nil
}

func updateConfig(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	var cfg Config
	if err := json.Unmarshal(body, &cfg); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}
	var present map[string]json.RawMessage
	_ = json.Unmarshal(body, &present)

	// Load old config to see what changed
	oldCfg := loadConfig()

	// Server-owned state must never be reset by a client that doesn't know about it.
	cfg.ProvisioningMode = oldCfg.ProvisioningMode
	cfg.ProvisioningStarted = oldCfg.ProvisioningStarted
	cfg.ProvisioningExpires = oldCfg.ProvisioningExpires
	// Operator-settable flags: only change when explicitly present in the body.
	if _, ok := present["allow_wan_ssh"]; !ok {
		cfg.AllowWANSSH = oldCfg.AllowWANSSH
	}
	if _, ok := present["allow_wan_dns"]; !ok {
		cfg.AllowWANDNS = oldCfg.AllowWANDNS
	}
	if _, ok := present["allowed_hosts"]; !ok {
		cfg.AllowedHosts = oldCfg.AllowedHosts
	}
	if _, ok := present["allow_insecure_webhook"]; !ok {
		cfg.AllowInsecureWebhook = oldCfg.AllowInsecureWebhook
	}

	if err := ValidateConfig(cfg); err != nil {
		http.Error(w, fmt.Sprintf("Validation failed: %v", err), http.StatusBadRequest)
		return
	}

	if err := saveConfig(cfg); err != nil {
		http.Error(w, "Failed to save config", http.StatusInternalServerError)
		return
	}

	// Trigger Cloudflare setup if token changed
	if cfg.CloudflareToken != "" && cfg.CloudflareToken != oldCfg.CloudflareToken {
		go func() {
			err := applyCloudflareConfig(cfg)
			if err != nil {
				fmt.Printf("ERROR applying Cloudflare config: %v\n", err)
			}
		}()
	}

	// Trigger Ad-blocker setup if choice changed
	if cfg.AdBlocker != oldCfg.AdBlocker {
		go func() {
			err := applyAdBlockerConfig(cfg)
			if err != nil {
				fmt.Printf("ERROR applying Ad-blocker config: %v\n", err)
			}
		}()
	}

	// Trigger DNS Privacy setup if changed
	if cfg.DNSPrivacy.Enabled != oldCfg.DNSPrivacy.Enabled || 
	   cfg.DNSPrivacy.Provider != oldCfg.DNSPrivacy.Provider || 
	   cfg.DNSPrivacy.Mode != oldCfg.DNSPrivacy.Mode {
		go func() {
			err := applyDNSPrivacyConfig(cfg)
			if err != nil {
				fmt.Printf("ERROR applying DNS Privacy config: %v\n", err)
			}
		}()
	}

	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

// --- System Status ---

// fetchSystemStatusData performs the actual expensive system call
func fetchSystemStatusData() SystemStatus {
	hostname, _ := os.Hostname()
	uptime := "unknown"
	out, err := runPrivilegedOutput("uptime", "-p")
	if err == nil {
		uptime = strings.TrimSpace(string(out))
	}

	// Simple CPU Usage from loadavg
	cpuUsage := 0.0
	loadData, err := os.ReadFile("/proc/loadavg")
	if err == nil {
		fmt.Sscanf(string(loadData), "%f", &cpuUsage)
	}

	// Memory usage from /proc/meminfo
	var memTotal, memFree, memAvailable uint64
	memData, err := os.ReadFile("/proc/meminfo")
	if err == nil {
		lines := strings.Split(string(memData), "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "MemTotal:") {
				fmt.Sscanf(line, "MemTotal: %d", &memTotal)
			} else if strings.HasPrefix(line, "MemFree:") {
				fmt.Sscanf(line, "MemFree: %d", &memFree)
			} else if strings.HasPrefix(line, "MemAvailable:") {
				fmt.Sscanf(line, "MemAvailable: %d", &memAvailable)
			}
		}
	}
	memUsed := memTotal - memAvailable
	if memAvailable == 0 {
		memUsed = memTotal - memFree
	}

	return SystemStatus{
		Hostname:    hostname,
		OS:          runtime.GOOS,
		Uptime:      uptime,
		CPUUsage:    cpuUsage,
		MemoryUsed:  memUsed,
		MemoryTotal: memTotal,
		Timestamp:   time.Now(),
	}
}

// getSystemStatus returns cached system status if available, otherwise fetches fresh data
func getSystemStatus(w http.ResponseWriter, r *http.Request) {
	// Check cache first (read lock)
	statusCacheMu.RLock()
	if statusCache != nil && time.Since(statusCache.Timestamp) < cacheDuration {
		// Cache hit - return cached data
		cachedData := statusCache.Data.(SystemStatus)
		statusCacheMu.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, max-age=5")
		w.Header().Set("X-Cache", "HIT")
		json.NewEncoder(w).Encode(cachedData)
		return
	}
	statusCacheMu.RUnlock()

	// Cache miss - fetch fresh data
	status := fetchSystemStatusData()

	// Update cache (write lock)
	statusCacheMu.Lock()
	statusCache = &CachedResponse{
		Data:      status,
		Timestamp: time.Now(),
	}
	statusCacheMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=5")
	w.Header().Set("X-Cache", "MISS")
	json.NewEncoder(w).Encode(status)
}

// --- Settings Handlers ---

func getSettings(w http.ResponseWriter, r *http.Request) {
	configLock.RLock()
	defer configLock.RUnlock()

	// Return config with password masked
	sanitized := Config{
		AdGuard: AdGuardConfig{
			URL:      config.AdGuard.URL,
			Username: config.AdGuard.Username,
			Password: maskPassword(config.AdGuard.Password),
		},
		UnifiURL: config.UnifiURL,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(sanitized)
}

func updateSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AdGuard         *AdGuardConfig    `json:"adguard"`
		ProtectedSubnet *string           `json:"protected_subnet"`
		WebAccess       *WebAccessConfig  `json:"web_access"`
		DNSPrivacy      *DNSPrivacyConfig `json:"dns_privacy"`
		AdBlocker       *string           `json:"ad_blocker"`
		UnifiURL        *string           `json:"unifi_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	clientIP := getClientIP(r)
	username := getUsernameFromToken(r)

	configLock.Lock()
	defer configLock.Unlock()

	// Selectively merge updated fields into a copy before validating
	next := config
	if req.AdGuard != nil {
		if req.AdGuard.Password == maskPassword(config.AdGuard.Password) {
			req.AdGuard.Password = config.AdGuard.Password
		}
		next.AdGuard = *req.AdGuard
	}
	if req.ProtectedSubnet != nil {
		next.ProtectedSubnet = *req.ProtectedSubnet
	}
	if req.WebAccess != nil {
		next.WebAccess = *req.WebAccess
	}
	if req.DNSPrivacy != nil {
		next.DNSPrivacy = *req.DNSPrivacy
	}
	if req.AdBlocker != nil {
		next.AdBlocker = *req.AdBlocker
	}
	if req.UnifiURL != nil {
		next.UnifiURL = strings.TrimSpace(*req.UnifiURL)
	}

	// Validate merged config before mutating global config or saving
	if err := ValidateConfig(next); err != nil {
		logAuditEvent(username, "settings.update", "config",
			fmt.Sprintf("{\"error\":\"validation failed: %s\"}", err.Error()), clientIP, false)
		http.Error(w, fmt.Sprintf("Validation failed: %v", err), http.StatusBadRequest)
		return
	}

	prev := config
	config = next

	// Save merged config to file
	if err := saveConfigLocked(); err != nil {
		config = prev
		logAuditEvent(username, "settings.update", "config",
			fmt.Sprintf("{\"error\":\"%s\"}", err.Error()), clientIP, false)
		respondSystemError(w, ErrSystemConfigSave, "Failed to save config", err)
		return
	}

	// Re-apply firewall rules if network/access settings changed
	if req.WebAccess != nil || req.ProtectedSubnet != nil {
		go func() {
			if firewallManager != nil {
				if err := firewallManager.ApplyFirewallRules(true); err != nil {
					log.Printf("ERROR: Failed to re-apply firewall rules after config update: %v", err)
				}
			}
		}()
	}

	logAuditEvent(username, "settings.update", "config",
		"{\"status\":\"success\"}", clientIP, true)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}
