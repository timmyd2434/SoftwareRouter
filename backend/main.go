package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Security Globals
var (
	loginAttempts = make(map[string]int)
	loginBanUntil = make(map[string]time.Time)
	loginMu       sync.Mutex

	// CSRF Protection
	csrfTokens    sync.Map // map[token]time.Time
	csrfExpiryDur = 24 * time.Hour
)

// Auth related constants and structs
const secretFilePath = "/etc/softrouter/token_secret.key"
const credentialsFilePath = "/etc/softrouter/user_credentials.json"
const metadataFilePath = "/etc/softrouter/interface_metadata.json"
const dhcpConfigPath = "/etc/softrouter/dhcp-config.json"
const dnsmasqDHCPPath = "/etc/dnsmasq.d/softrouter-dhcp.conf"

// tokenSecret is loaded at runtime from a protected file
var tokenSecret []byte

func loadTokenSecret() {
	data, err := os.ReadFile(secretFilePath)
	if err != nil {
		// SECURITY FIX (MEDIUM-2): Fail-safe approach - refuse to start without secret
		// Authentication security is non-negotiable
		log.Fatalf("CRITICAL: cannot read %s (%v). Refusing to start without cryptographic secret.", secretFilePath, err)
		// System will exit - no fallback
	}
	tokenSecret = data
}

type UserCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"` // SHA256 hashed
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Config represents the system configuration
type Config struct {
	AdGuard         AdGuardConfig   `json:"adguard"`
	TLS             TLSConfig       `json:"tls"`
	CORS            CORSConfig      `json:"cors"`
	ProtectedSubnet string          `json:"protected_subnet"`
	WebAccess       WebAccessConfig `json:"web_access"`
	DNSPrivacy      DNSPrivacyConfig `json:"dns_privacy"`

	// Merged AppConfig fields
	CloudflareToken string `json:"cf_token"`
	AdBlocker       string `json:"ad_blocker"` // "none", "adguard", "pihole"
	OpenVPNPort     int    `json:"openvpn_port"`
	VPNServer       struct {
		Endpoint     string `json:"endpoint"`      // Empty = auto-detect, or IP/hostname
		EndpointType string `json:"endpoint_type"` // "auto", "ip", "hostname"
		Port         int    `json:"port"`
		Protocol     string `json:"protocol"`
		DNS          string `json:"dns,omitempty"` // Empty = router LAN IP (fallback 10.8.0.1)
	} `json:"vpn_server"`
	IPSEnabled           bool     `json:"ips_enabled"`
	FirewallEnabled      bool     `json:"firewall_enabled"`
	BlockedAppCategories []string `json:"blocked_app_categories"`
	TrustProxies         bool     `json:"trust_proxies"`
	TrustedProxies       []string `json:"trusted_proxies"`

	// Provisioning / lockdown state (P0-1)
	ProvisioningMode    bool      `json:"provisioning_mode"`
	ProvisioningStarted time.Time `json:"provisioning_started_at"`
	ProvisioningExpires time.Time `json:"provisioning_expires_at"`
	AllowWANSSH         bool      `json:"allow_wan_ssh"`
	AllowWANDNS         bool      `json:"allow_wan_dns"`

	// Host allowlist for CORS / redirects (P2-3)
	AllowedHosts []string `json:"allowed_hosts"`

	// Reject plain-http webhooks unless explicitly allowed (P2-7)
	AllowInsecureWebhook bool `json:"allow_insecure_webhook"`

	// Optional custom URL for UniFi Controller sidebar link
	UnifiURL string `json:"unifi_url,omitempty"`

	// GuestSettings is filled in from guest_access.json just before the firewall is generated.
	GuestSettings GuestSettings `json:"-"`
}

// WireGuardEnabled reports whether a WireGuard server is configured (wg0.conf
// exists). Keyed on the file, not the live interface, so the firewall rules are
// present even when wg0 is down or starts after the firewall is applied.
func (c Config) WireGuardEnabled() bool {
	exists, err := wireGuardConfExists()
	if err != nil {
		// Unknown (for example the helper is down): do not open WireGuard ports on a guess.
		log.Printf("[WARN] cannot check whether %s exists: %v", wgConfPath, err)
		return false
	}
	return exists
}

type WebAccessConfig struct {
	AllowWAN     bool `json:"allow_wan"`
	WANPortHTTP  int  `json:"wan_port_http"`
	WANPortHTTPS int  `json:"wan_port_https"`
}

type AdGuardConfig struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type TLSConfig struct {
	Enabled  bool   `json:"enabled"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	Port     string `json:"port"` // Default ":443"
}

type DNSPrivacyConfig struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider"` // "cloudflare", "quad9", "google"
	Mode     string `json:"mode"`     // "dot", "doh"
}

type CORSConfig struct {
	AllowedOrigins []string `json:"allowed_origins"`
}

var (
	config     Config
	configLock sync.RWMutex
	configPath = "/etc/softrouter/config.json"
)

// wgBlanketMasqueradePostUp is the rule older versions wrote into wg0.conf. It has no
// interface match, so it masqueraded every packet leaving the router, including
// LAN-to-LAN and VLAN traffic, which hid real client addresses from servers.
const wgBlanketMasqueradePostUp = "PostUp = nft add rule inet wg-filter postrouting masquerade"

// wgScopedMasqueradePostUp only masquerades traffic that arrived from wg0 and is
// leaving through another interface. Internet-bound traffic is also masqueraded by
// the main firewall's WAN rules, so this only matters for peers reaching other networks.
const wgScopedMasqueradePostUp = `PostUp = nft add rule inet wg-filter postrouting iifname "wg0" oifname != "wg0" masquerade`

// wireGuardBaseConf returns a fresh server config for the given private key.
func wireGuardBaseConf(privKey string) string {
	return "[Interface]\n" +
		"PrivateKey = " + privKey + "\n" +
		"Address = 10.8.0.1/24\n" +
		"ListenPort = 51820\n" +
		"PostUp = nft add table inet wg-filter\n" +
		"PostUp = nft add chain inet wg-filter postrouting '{ type nat hook postrouting priority 100; policy accept; }'\n" +
		wgScopedMasqueradePostUp + "\n" +
		"PostDown = nft delete table inet wg-filter\n"
}

// scopeWireGuardMasquerade replaces the legacy unscoped masquerade line in an existing
// wg0.conf and leaves everything else (peers, hand edits) untouched.
func scopeWireGuardMasquerade(conf string) (string, bool) {
	lines := strings.Split(conf, "\n")
	changed := false
	for i, line := range lines {
		if strings.TrimSpace(line) == wgBlanketMasqueradePostUp {
			lines[i] = wgScopedMasqueradePostUp
			changed = true
		}
	}
	if !changed {
		return conf, false
	}
	return strings.Join(lines, "\n"), true
}

func initWireGuard() {
	configDir := "/etc/softrouter"
	wgDir := "/etc/wireguard"
	os.MkdirAll(configDir, 0750)
	_ = mkdirManagedDir(wgDir, 0700)

	privPath := filepath.Join(configDir, "vpn_server_private.key")
	pubPath := filepath.Join(configDir, "vpn_server_public.key")
	confPath := filepath.Join(wgDir, "wg0.conf")

	if _, err := os.Stat(privPath); os.IsNotExist(err) {
		fmt.Println("Initializing WireGuard Server Keys...")
		privKey, err := runPrivilegedOutput("wg", "genkey")
		if err != nil {
			log.Printf("[WARN] WireGuard key generation failed (is wireguard-tools installed?): %v", err)
			return
		}
		if len(strings.TrimSpace(string(privKey))) == 0 {
			log.Printf("[WARN] WireGuard generated empty private key")
			return
		}
		if err := os.WriteFile(privPath, privKey, 0600); err != nil {
			log.Printf("[ERROR] Failed to write WireGuard private key: %v", err)
			return
		}

		pubKey, err := deriveWireGuardPublicKey(privKey)
		if err != nil {
			log.Printf("[ERROR] WireGuard public key derivation failed: %v", err)
			return
		}
		if err := os.WriteFile(pubPath, pubKey, 0600); err != nil {
			log.Printf("[ERROR] Failed to write WireGuard public key: %v", err)
			return
		}
	}

	needConfig := false
	if exists, existsErr := managedPathExists(confPath); existsErr != nil {
		log.Printf("[ERROR] cannot check %s: %v", confPath, existsErr)
	} else if !exists {
		needConfig = true
	} else if confData, err := readManagedFile(confPath); err == nil {
		if strings.Contains(string(confData), "postrouting { type nat") {
			log.Println("[INFO] WireGuard wg0.conf contains unquoted PostUp syntax. Updating...")
			needConfig = true
		} else if fixed, changed := scopeWireGuardMasquerade(string(confData)); changed {
			// Older versions wrote a masquerade rule with no interface match, which
			// rewrote the source address of ALL forwarded traffic (LAN, VLANs, ...).
			if err := writeRootConfigAtomic(confPath, []byte(fixed), 0600); err != nil {
				log.Printf("[ERROR] Failed to scope WireGuard masquerade rule: %v", err)
			} else {
				log.Println("[INFO] Scoped the WireGuard masquerade rule in wg0.conf to wg0 traffic; restart wg-quick@wg0 to apply it")
			}
		}
	}

	if needConfig {
		fmt.Println("Initializing WireGuard Base Config...")
		// #nosec G304 G703: path is validated or constructed from safe internal sources
		privData, err := os.ReadFile(privPath)
		if err != nil {
			log.Printf("[ERROR] Failed to read WireGuard private key for config: %v", err)
			return
		}
		baseConf := wireGuardBaseConf(strings.TrimSpace(string(privData)))
		// #nosec G304 G703: path is validated or constructed from safe internal sources
		if err := writeRootConfig(confPath, []byte(baseConf), 0600); err != nil {
			log.Printf("[ERROR] Failed to write WireGuard config: %v", err)
			return
		}
	}
}

type UpdateCredsRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewUsername     string `json:"newUsername"`
	NewPassword     string `json:"newPassword"`
}

// SystemStatus represents the basic health and info
type SystemStatus struct {
	Hostname    string    `json:"hostname"`
	OS          string    `json:"os"`
	Uptime      string    `json:"uptime"`
	CPUUsage    float64   `json:"cpu_usage"`
	MemoryUsed  uint64    `json:"memory_used"`
	MemoryTotal uint64    `json:"memory_total"`
	Timestamp   time.Time `json:"timestamp"`
}

// Response cache for expensive operations
type CachedResponse struct {
	Data      interface{}
	Timestamp time.Time
	mu        sync.RWMutex
}

// Global caches for performance optimization
var (
	statusCache   *CachedResponse
	statusCacheMu sync.RWMutex
	cacheDuration = 5 * time.Second // Cache responses for 5 seconds
)

// InterfaceInfo represents a network interface
type InterfaceInfo struct {
	Index         int      `json:"index"`
	Name          string   `json:"name"`
	MAC           string   `json:"mac"`
	IPAddresses   []string `json:"ip_addresses"`   // IPv4 addresses
	IPv6Addresses []string `json:"ipv6_addresses"` // IPv6 addresses
	MTU           int      `json:"mtu"`
	Flags         string   `json:"flags"`
	IsUp          bool     `json:"is_up"`
	BytesSent     uint64   `json:"bytes_sent,omitempty"` // Placeholder
	BytesRecv     uint64   `json:"bytes_recv,omitempty"` // Placeholder
}



// InterfaceMetadata stores custom labels and descriptions for interfaces
type InterfaceMetadata struct {
	InterfaceName string `json:"interface_name"`
	Label         string `json:"label"`       // WAN, LAN, DMZ, Guest, etc.
	Description   string `json:"description"` // User-provided description
	Color         string `json:"color"`       // Color for UI display
}

// VPNClientConfig represents a generated WireGuard client profile
type VPNClientConfig struct {
	ClientName string `json:"name"`
	PublicKey  string `json:"public_key"`
	CreatedAt  string `json:"created_at"`
	IPAddress  string `json:"ip_address"`
}



// DHCPConfig represents DHCP configuration for a single interface
type DHCPConfig struct {
	Enabled    bool     `json:"enabled"`
	StartIP    string   `json:"startIP"`
	EndIP      string   `json:"endIP"`
	LeaseTime  string   `json:"leaseTime"` // e.g., "12h"
	Gateway    string   `json:"gateway"`
	DNSServers []string `json:"dnsServers"`

	// DHCPv6 fields
	EnabledIPv6    bool     `json:"enabledIPv6"`
	StartIPv6      string   `json:"startIPv6"`      // e.g., "2001:db8::100"
	EndIPv6        string   `json:"endIPv6"`        // e.g., "2001:db8::200"
	LeaseTimeIPv6  string   `json:"leaseTimeIPv6"`  // e.g., "12h"
	DNSServersIPv6 []string `json:"dnsServersIPv6"` // IPv6 DNS servers
}

// DHCPConfigStore manages all DHCP configurations
type DHCPConfigStore struct {
	Configs      map[string]DHCPConfig `json:"configs"` // Key: interface name
	StaticLeases []StaticLease         `json:"static_leases"`
}

// StaticLease represents a static DHCP reservation
type StaticLease struct {
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

// DHCPLease represents an active DHCP lease
type DHCPLease struct {
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	Hostname   string `json:"hostname"`
	Expires    string `json:"expires"`
	Interface  string `json:"interface"`
	Vendor     string `json:"vendor"`
	DeviceName string `json:"device_name"` // User overridden name
	DeviceType string `json:"device_type"` // User classified type
}

const configFilePath = "/etc/softrouter/config.json"

// InterfaceMetadataStore manages interface metadata
type InterfaceMetadataStore struct {
	Metadata map[string]InterfaceMetadata `json:"metadata"`
}



// Security Validation Helpers

func isValidClientName(name string) bool {
	// Only allow alphanumeric, dash, and underscore
	// No dots, slashes, or other special characters to prevent path traversal
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, ch := range name {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

// writeJSON safely encodes data as JSON to the response writer with error handling
func writeJSON(w http.ResponseWriter, data interface{}) {
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("ERROR: Failed to encode JSON response: %v", err)
		// Don't write error to client if headers already sent
	}
}

// safeClose safely closes a file and logs any errors
func safeClose(f *os.File, context string) {
	if err := f.Close(); err != nil {
		log.Printf("WARNING: Failed to close file (%s): %v", context, err)
	}
}

// hostHeaderAllowed implements the Host allowlist (P2-3). IP literals and
// localhost are always accepted (not DNS-rebindable); hostnames must be listed
// in config.allowed_hosts. If no allowlist is configured, behaviour is unchanged.
func hostHeaderAllowed(hostport string) bool {
	configLock.RLock()
	allowedHosts := config.AllowedHosts
	configLock.RUnlock()
	if len(allowedHosts) == 0 {
		return true
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) != nil || strings.EqualFold(host, "localhost") {
		return true
	}
	for _, a := range allowedHosts {
		if strings.EqualFold(a, host) {
			return true
		}
	}
	return false
}

// securityHeadersMiddleware sets every security header in one place and
// enforces the Host allowlist. It must wrap the CORS middleware.
func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostHeaderAllowed(r.Host) {
			log.Printf("SECURITY: Rejected request with unrecognised Host %q from %s", r.Host, r.RemoteAddr)
			http.Error(w, "Misdirected request", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-XSS-Protection", "0") // legacy auditor is itself an attack surface; rely on CSP
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// expensiveOpsMiddleware rate-limits costly endpoints per client IP and allows
// only one such operation to run at a time (global semaphore).
var expensiveSem = make(chan struct{}, 1)

func expensiveOpsMiddleware(next http.Handler) http.Handler {
	opLimiter := NewRateLimiter()    // 5 per 10 min
	backupLimiter := NewRateLimiter() // 2 per 10 min
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		ip := getClientIP(r)
		switch r.URL.Path {
		case "/api/backup/create":
			if !backupLimiter.Allow(ip, 2, 10*time.Minute) {
				http.Error(w, "Too many backup requests. Try again later.", http.StatusTooManyRequests)
				return
			}
		case "/api/backup/restore", "/api/backup/restore-local", "/api/system/update/apply", "/api/diagnostics/speedtest":
			if !opLimiter.Allow(ip, 5, 10*time.Minute) {
				http.Error(w, "Too many requests. Try again later.", http.StatusTooManyRequests)
				return
			}
			select {
			case expensiveSem <- struct{}{}:
				defer func() { <-expensiveSem }()
			default:
				http.Error(w, "Another maintenance operation is already running", http.StatusTooManyRequests)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func enableCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Get allowed origins from config
		configLock.RLock()
		allowedOrigins := config.CORS.AllowedOrigins
		configLock.RUnlock()

		// Default to empty (same-origin only) in production, but localhost:5173 in testing/dev
		if len(allowedOrigins) == 0 {
			if isTesting || os.Getenv("ENV") == "development" {
				allowedOrigins = []string{"http://localhost:5173"}
			} else {
				allowedOrigins = []string{}
			}
		}

		origin := r.Header.Get("Origin")
		allowed := false

		if origin != "" {
			// Check if same-origin (matches Host)
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			sameOrigin := fmt.Sprintf("%s://%s", scheme, r.Host)
			if origin == sameOrigin && hostHeaderAllowed(r.Host) {
				allowed = true
			}

			// Check allowed origins config
			if !allowed {
				for _, allowedOrigin := range allowedOrigins {
					if origin == allowedOrigin {
						allowed = true
						break
					}
				}
			}

			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS, PUT, DELETE")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token")
			} else {
				log.Printf("SECURITY: Blocked CORS request from unauthorized origin: %s", origin)
			}
		}

		// NOTE: security headers (CSP, HSTS, ...) are set in exactly one place:
		// securityHeadersMiddleware, so nothing here can overwrite them.
		w.Header().Add("Vary", "Origin")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// maxBodyMiddleware wraps all request bodies with http.MaxBytesReader to prevent
// memory exhaustion attacks (Go's equivalent of buffer overflow protection).
// SECURITY: This is a defense-in-depth measure — individual endpoints with
// multipart forms already have their own ParseMultipartForm limits.
func maxBodyMiddleware(next http.Handler, maxBytes int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip body limit for multipart uploads (they have their own limits)
		contentType := r.Header.Get("Content-Type")
		if r.Body != nil && !strings.HasPrefix(contentType, "multipart/") {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// --- Audit Helpers ---

// getClientIP extracts the client IP address from the request
func getClientIP(r *http.Request) string {
	configLock.RLock()
	trust := config.TrustProxies
	trustedProxies := config.TrustedProxies
	configLock.RUnlock()

	ip, _, _ := net.SplitHostPort(r.RemoteAddr)

	if trust {
		isTrusted := false
		for _, proxy := range trustedProxies {
			if proxy == ip {
				isTrusted = true
				break
			}
			if _, subnet, err := net.ParseCIDR(proxy); err == nil {
				parsedIP := net.ParseIP(ip)
				if parsedIP != nil && subnet.Contains(parsedIP) {
					isTrusted = true
					break
				}
			}
		}

		// Also default to trust loopback proxies
		if ip == "127.0.0.1" || ip == "::1" {
			isTrusted = true
		}

		if isTrusted {
			// Check X-Forwarded-For header first (if behind proxy)
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				ips := strings.Split(xff, ",")
				for i := len(ips) - 1; i >= 0; i-- {
					candidate := strings.TrimSpace(ips[i])
					cTrusted := false
					for _, proxy := range trustedProxies {
						if proxy == candidate {
							cTrusted = true
							break
						}
						if _, subnet, err := net.ParseCIDR(proxy); err == nil {
							if parsedIP := net.ParseIP(candidate); parsedIP != nil && subnet.Contains(parsedIP) {
								cTrusted = true
								break
							}
						}
					}
					if candidate == "127.0.0.1" || candidate == "::1" {
						cTrusted = true
					}
					if !cTrusted {
						return candidate
					}
				}
				return strings.TrimSpace(ips[0])
			}

			// Check X-Real-IP header
			if xri := r.Header.Get("X-Real-IP"); xri != "" {
				return xri
			}
		}
	}

	return ip
}

// --- Handlers ---

// --- VPN Handlers ---



// VLANCreateRequest represents a request to create a VLAN interface
type VLANCreateRequest struct {
	ParentInterface string `json:"parentInterface"` // e.g., "eth0"
	VLANId          int    `json:"vlanId"`          // e.g., 10
}

// IPConfigRequest represents IP address configuration
type IPConfigRequest struct {
	InterfaceName string `json:"interfaceName"` // e.g., "eth0" or "eth0.10"
	IPAddress     string `json:"ipAddress"`     // e.g., "192.168.10.1/24"
	Action        string `json:"action"`        // "add" or "del"
}

// InterfaceStateRequest for bringing interface up/down
type InterfaceStateRequest struct {
	InterfaceName string `json:"interfaceName"`
	State         string `json:"state"` // "up" or "down"
}



// loadSystemConfig loads configuration from file or uses defaults
func loadSystemConfig() {
	configLock.Lock()
	defer configLock.Unlock()

	// Create config directory if it doesn't exist
	os.MkdirAll(filepath.Dir(configPath), 0750)

	// Try to read existing config file
	data, err := os.ReadFile(configPath)
	if err != nil {
		// File doesn't exist, use defaults
		config = Config{
			ProtectedSubnet: "10.0.0.0/24",
			WebAccess: WebAccessConfig{
				AllowWAN:     false,
				WANPortHTTP:  980,
				WANPortHTTPS: 9443,
			},
			FirewallEnabled: true,
			AllowWANSSH:     true,
			AllowWANDNS:     true,
			TLS: TLSConfig{
				Enabled:  true,
				CertFile: tlsCertPath,
				KeyFile:  tlsKeyPath,
				Port:     ":443",
			},
			AdGuard: AdGuardConfig{
				URL:      getEnvOrDefault("AGH_URL", "http://localhost:3000"),
				Username: os.Getenv("AGH_USERNAME"),
				Password: os.Getenv("AGH_PASSWORD"),
			},
		}
		// Fresh install: open the time-boxed provisioning window
		startProvisioningWindowLocked()
		saveConfigLocked()
		return
	}

	// Parse existing config
	if err := json.Unmarshal(data, &config); err != nil {
		fmt.Printf("Error parsing config file: %v. Using defaults.\n", err)
	}

	// Upgrade Logic: If WebAccess ports are uninitialized, set defaults
	if config.WebAccess.WANPortHTTP == 0 {
		config.WebAccess.WANPortHTTP = 980
	}
	if config.WebAccess.WANPortHTTPS == 0 {
		config.WebAccess.WANPortHTTPS = 9443
	}

	// Upgrade Logic: If TLS is uninitialized, enable it with defaults
	if !config.TLS.Enabled && config.TLS.CertFile == "" {
		config.TLS.Enabled = true
		config.TLS.CertFile = tlsCertPath
		config.TLS.KeyFile = tlsKeyPath
		config.TLS.Port = ":443"
		saveConfigLocked()
		log.Println("Config upgrade: TLS enabled with default self-signed certificate paths")
	}

	// Environment variables override config file
	if url := os.Getenv("AGH_URL"); url != "" {
		config.AdGuard.URL = url
	}
	if username := os.Getenv("AGH_USERNAME"); username != "" {
		config.AdGuard.Username = username
	}
	if password := os.Getenv("AGH_PASSWORD"); password != "" {
		config.AdGuard.Password = password
	}
}

func getEnvOrDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func saveConfigLocked() error {
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(configPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

func maskPassword(password string) string {
	if password == "" {
		return ""
	}
	return "****"
}



func main() {
	// "softrouter-backend privhelper" runs the root-only helper (softrouter-privhelper.service).
	// "softrouter-backend discovery" runs the unprivileged SSDP responder (softrouter-discovery.service).
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "privhelper":
			runPrivHelper()
			return
		case "discovery":
			runDiscoveryService()
			return
		}
	}
	loadSystemConfig()
	loadTokenSecret()
	applyInterfacesConfig() // Restore custom interfaces (Bonds, VLANs, Bridges, IP configuration)
	pruneStaleVLANMetadata() // Forget labels of VLANs that were deleted
	initWireGuard()
	InitQoS() // 4. Initialize Networking

	initPortForwarding()
	loadGuestAllowRules() // Guest/IoT exceptions must be loaded before the boot-time firewall apply
	InitFirewallManager()
	// Apply rules initially — skip watchdog since there's no user to confirm at boot
	// ApplyFirewallRules emits a safe baseline when the firewall is disabled
	// (never an empty ruleset), and WAN SSH/DNS only while provisioning.
	if err := firewallManager.ApplyFirewallRules(true); err != nil {
		log.Printf("[FIREWALL] Boot apply failed: %v", err)
	}
	startProvisioningExpiry()
	InitDNSServices() // Initialize DHCP (dnsmasq) and DNS services

	initTrafficStats()
	initDeviceTraffic()
	initDynamicRouting()
	initParentalControls()
	initUPnP()
	initDeviceFingerprint()

	// Initialize audit logging
	if err := initAuditLog(); err != nil {
		log.Printf("WARNING: Failed to initialize audit log: %v", err)
	}
	startAuditLogRotation()
	initNotifications()

	// Initialize rate limiters
	authLimiter := NewRateLimiter()  // 10 req/min for login
	writeLimiter := NewRateLimiter() // 30 req/min for mutations
	readLimiter := NewRateLimiter()  // 60 req/min for reads

	// Rate-limited middleware helpers
	// authWrite: auth + CSRF + rate limit for state-changing endpoints
	authWrite := func(handler http.HandlerFunc) http.HandlerFunc {
		return rateLimitMiddleware(writeLimiter, 30, time.Minute)(authMiddleware(csrfMiddleware(handler)))
	}
	// authRead: auth + rate limit for read-only endpoints
	authRead := func(handler http.HandlerFunc) http.HandlerFunc {
		return rateLimitMiddleware(readLimiter, 60, time.Minute)(authMiddleware(handler))
	}


	cleanupCSRFTokens()   // Start CSRF token cleanup
	startSessionCleanup() // Start session cleanup

	mux := http.NewServeMux()

	// SECURITY: Wrap all handlers with a max body size limit to prevent
	// memory exhaustion attacks (Go's equivalent of buffer overflow protection).
	// Multipart endpoints (VPN upload, backup restore) have their own ParseMultipartForm limits.
	const maxBodySize = 1 << 20 // 1 MB
	wrappedMux := maxBodyMiddleware(mux, maxBodySize)

	// Public Auth Endpoints (strict 10 req/min to prevent brute force)
	mux.HandleFunc("POST /api/login", rateLimitMiddleware(authLimiter, 10, time.Minute)(login))
	mux.HandleFunc("POST /api/logout", authMiddleware(csrfMiddleware(logout)))

	// CSRF Token Endpoint  (authenticated)
	mux.HandleFunc("GET /api/csrf-token", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		token := generateCSRFToken()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"token": token})
	}))

	// Protected Endpoints
	mux.HandleFunc("GET /api/status", authRead(getSystemStatus))
	// Configuration
	mux.HandleFunc("GET /api/config", authRead(getConfig))
	mux.HandleFunc("POST /api/config", authWrite(updateConfig))

	// Lockdown: close provisioning/WAN management exposure
	mux.HandleFunc("POST /api/system/lockdown", authWrite(lockdownHandler))

	// System Setup Wizard (public, rate-limited, minimal response)
	mux.HandleFunc("GET /api/system/needs-setup", rateLimitMiddleware(readLimiter, 20, time.Minute)(func(w http.ResponseWriter, r *http.Request) {
		// This endpoint doesn't require auth - it's checked before login
		needsSetup := isFirstBoot() && needsWANConfiguration()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{
			"needs_setup": needsSetup,
		})
	}))

	mux.HandleFunc("POST /api/interface/metadata/bulk", authMiddleware(csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Updates []struct {
				Interface string `json:"interface"`
				Label     string `json:"label"`
			} `json:"updates"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		metaStore, _ := loadInterfaceMetadata()
		if metaStore == nil {
			metaStore = &InterfaceMetadataStore{
				Metadata: make(map[string]InterfaceMetadata),
			}
		}

		// Validate everything BEFORE storing: these values end up in nft rulesets.
		if len(req.Updates) > 128 {
			http.Error(w, "Too many updates", http.StatusBadRequest)
			return
		}
		for _, update := range req.Updates {
			if !isValidInterfaceName(update.Interface) {
				http.Error(w, "Invalid interface name", http.StatusBadRequest)
				return
			}
			if err := validateInterfaceLabel(update.Label); err != nil {
				http.Error(w, "Invalid label: "+err.Error(), http.StatusBadRequest)
				return
			}
		}

		// Apply all updates
		for _, update := range req.Updates {
			metaStore.Metadata[update.Interface] = InterfaceMetadata{
				Label: update.Label,
			}
		}

		if err := saveInterfaceMetadata(metaStore); err != nil {
			http.Error(w, "Failed to save metadata", http.StatusInternalServerError)
			return
		}

		// Mark first boot complete
		if err := markFirstBootComplete(); err != nil {
			log.Printf("Warning: Failed to mark first boot complete: %v", err)
		}

		// Log audit event
		logAuditEvent(getUsernameFromToken(r), "system.setup", "interface_labels",
			fmt.Sprintf("{\"updates\":%d}", len(req.Updates)), getClientIP(r), true)

		// Regenerate firewall with new labels
		go func() {
			if err := firewallManager.ApplyFirewallRules(false); err != nil {
				log.Printf("Error regenerating firewall after setup: %v", err)
			}
		}()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "success"})
	})))
	mux.HandleFunc("POST /api/auth/update-credentials", authMiddleware(csrfMiddleware(updateCredentials)))
	mux.HandleFunc("GET /api/settings", authMiddleware(getSettings))
	mux.HandleFunc("POST /api/settings", authMiddleware(csrfMiddleware(updateSettings)))

	// Audit Logs
	mux.HandleFunc("GET /api/audit/logs", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		// Parse query parameters for filtering
		startTimeStr := r.URL.Query().Get("start")
		endTimeStr := r.URL.Query().Get("end")
		actionFilter := r.URL.Query().Get("action")
		userFilter := r.URL.Query().Get("user")
		limitStr := r.URL.Query().Get("limit")

		var startTime, endTime time.Time
		var limit int = 100 // Default limit

		if startTimeStr != "" {
			if t, err := time.Parse(time.RFC3339, startTimeStr); err == nil {
				startTime = t
			}
		}
		if endTimeStr != "" {
			if t, err := time.Parse(time.RFC3339, endTimeStr); err == nil {
				endTime = t
			}
		}
		if limitStr != "" {
			fmt.Sscanf(limitStr, "%d", &limit)
		}
		if limit < 1 {
			limit = 100
		}
		if limit > 1000 {
			limit = 1000 // hard cap
		}
		offset := 0
		if offStr := r.URL.Query().Get("offset"); offStr != "" {
			fmt.Sscanf(offStr, "%d", &offset)
		}
		if offset < 0 || offset > 100000 {
			offset = 0
		}

		logs, err := getAuditLogsPage(startTime, endTime, actionFilter, userFilter, offset, limit)
		if err != nil {
			log.Printf("[ERROR] Failed to retrieve audit logs: %v", err)
			respondSystemError(w, ErrGenericInternalError, "Failed to retrieve audit logs", err)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(logs)
	}))

	// POST only, CSRF-protected; the password travels in the JSON body, never in the URL.
	mux.HandleFunc("POST /api/backup/create", authMiddleware(csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Password string `json:"password"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		password := req.Password

		if len(password) < 8 {
			http.Error(w, "A backup password of at least 8 characters is required (JSON body)", http.StatusBadRequest)
			return
		}

		backupData, err := createBackup(password)
		if err != nil {
			logAuditEvent(getUsernameFromToken(r), "backup.create", "system",
				fmt.Sprintf("{\"error\":\"%s\"}", err.Error()), getClientIP(r), false)
			respondSystemError(w, ErrSystemBackupFailed, "Failed to create backup", err)
			return
		}

		logAuditEvent(getUsernameFromToken(r), "backup.create", "system",
			"{\"status\":\"success\"}", getClientIP(r), true)

		// Send backup as downloadable encrypted file
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"softrouter-backup-%s.enc\"",
			time.Now().Format("2006-01-02-150405")))
		w.Write(backupData)
	})))

	mux.HandleFunc("POST /api/backup/restore", authMiddleware(csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10 MB limit for backup file
		var backupData []byte
		var password string

		// Try parsing as multipart form first (standard file upload)
		if err := r.ParseMultipartForm(10 << 20); err == nil {
			file, _, err := r.FormFile("file")
			if err == nil {
				defer file.Close()
				backupData, err = io.ReadAll(file)
				if err != nil {
					http.Error(w, "Failed to read uploaded file", http.StatusBadRequest)
					return
				}
			}
			password = r.FormValue("password")
		}

		// Fallback to query parameters if form didn't provide them
		if password == "" {
			password = r.URL.Query().Get("password")
		}

		// Fallback to JSON body if not multipart
		if len(backupData) == 0 {
			// Read raw body if we couldn't parse multipart
			bodyBytes, err := io.ReadAll(r.Body)
			if err == nil && len(bodyBytes) > 0 {
				var req struct {
					Data     []byte `json:"data"`
					Password string `json:"password"`
				}
				if err := json.Unmarshal(bodyBytes, &req); err == nil {
					backupData = req.Data
					if password == "" {
						password = req.Password
					}
				} else {
					// Assume body is raw backup bytes
					backupData = bodyBytes
				}
			}
		}

		if len(backupData) == 0 {
			http.Error(w, "No backup data provided", http.StatusBadRequest)
			return
		}

		if password == "" {
			http.Error(w, "Password is required to restore an encrypted backup", http.StatusBadRequest)
			return
		}

		// Restore system
		if err := restoreBackup(backupData, password); err != nil {
			logAuditEvent(getUsernameFromToken(r), "backup.restore", "system",
				fmt.Sprintf("{\"error\":\"%s\"}", err.Error()), getClientIP(r), false)
			respondSystemError(w, ErrSystemRestoreFailed, "Failed to restore backup", err)
			return
		}

		logAuditEvent(getUsernameFromToken(r), "backup.restore", "system",
			"{\"status\":\"success\"}", getClientIP(r), true)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"status":  "success",
			"message": "System restored from backup. Please review settings and restart services if needed.",
		})
	})))

	mux.HandleFunc("POST /api/backup/restore-local", authMiddleware(csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Filename string `json:"filename"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		if req.Filename == "" {
			http.Error(w, "Filename is required", http.StatusBadRequest)
			return
		}

		if req.Password == "" {
			http.Error(w, "Password is required for local restore", http.StatusBadRequest)
			return
		}

		// Prevent path traversal
		safeName := filepath.Base(req.Filename)
		if safeName == "." || safeName == "/" {
			http.Error(w, "Invalid filename", http.StatusBadRequest)
			return
		}

		backupFilePath := filepath.Join(backupDir, safeName)
		// Read backup file
		// #nosec G304: path is constructed from safe inputs
		backupData, err := os.ReadFile(backupFilePath)
		if err != nil {
			log.Printf("ERROR: Failed to read local backup file: %v", err)
			respondSystemError(w, ErrSystemRestoreFailed, "Failed to read backup file", err)
			return
		}

		// Restore system
		if err := restoreBackup(backupData, req.Password); err != nil {
			logAuditEvent(getUsernameFromToken(r), "backup.restore_local", "system",
				fmt.Sprintf("{\"filename\":\"%s\",\"error\":\"%s\"}", safeName, err.Error()), getClientIP(r), false)
			respondSystemError(w, ErrSystemRestoreFailed, "Failed to restore backup", err)
			return
		}

		logAuditEvent(getUsernameFromToken(r), "backup.restore_local", "system",
			fmt.Sprintf("{\"filename\":\"%s\",\"status\":\"success\"}", safeName), getClientIP(r), true)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"status":  "success",
			"message": "System restored from local backup successfully.",
		})
	})))

	mux.HandleFunc("GET /api/backup/list", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		backups, err := listBackups()
		if err != nil {
			log.Printf("[ERROR] Failed to list backups: %v", err)
			respondSystemError(w, ErrGenericInternalError, "Failed to list backups", err)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(backups)
	}))

	mux.HandleFunc("DELETE /api/backup/delete", authMiddleware(csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		filename := r.URL.Query().Get("filename")
		if filename == "" {
			respondInvalidRequest(w, "filename query parameter is required")
			return
		}

		if err := deleteBackupFile(filename); err != nil {
			log.Printf("[ERROR] Failed to delete backup %s: %v", filename, err)
			respondSystemError(w, ErrGenericInternalError, "Failed to delete backup", err)
			return
		}

		logAuditEvent(getUsernameFromToken(r), "backup.delete", filename, "Deleted backup file", getClientIP(r), true)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"success": true})
	})))

	// System Update
	mux.HandleFunc("GET /api/system/update/status", authMiddleware(getUpdateStatus))
	mux.HandleFunc("POST /api/system/update/apply", authMiddleware(csrfMiddleware(applyUpdate)))

	// Session Management
	mux.HandleFunc("GET /api/sessions", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		username := getUsernameFromToken(r)
		sessions := sessionStore.ListSessions(username)
		log.Printf("GET /api/sessions: user=%s, found %d sessions", username, len(sessions))

		// Extract token value without "Bearer " prefix for comparison
		currentToken := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		safeInfo := make([]SessionInfo, len(sessions))
		for i, s := range sessions {
			safeInfo[i] = s.ToSafeInfo(currentToken)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(safeInfo)
	}))

	mux.HandleFunc("DELETE /api/sessions", authMiddleware(csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.URL.Query().Get("id")
		if sessionID == "" {
			sessionID = r.URL.Query().Get("token")
		}
		username := getUsernameFromToken(r)

		if sessionID == "" {
			http.Error(w, "Session ID parameter required", http.StatusBadRequest)
			return
		}

		deleted := sessionStore.DeleteSessionByID(sessionID, username)
		if !deleted {
			http.Error(w, "Cannot revoke this session or session not found", http.StatusForbidden)
			return
		}

		logAuditEvent(username, "session.revoke", "session",
			fmt.Sprintf("{\"id\":\"%s\"}", sessionID), getClientIP(r), true)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "success"})
	})))

	mux.HandleFunc("GET /api/interfaces", authMiddleware(getInterfaces))
	mux.HandleFunc("POST /api/interfaces/vlan", authMiddleware(csrfMiddleware(createVLAN)))
	mux.HandleFunc("DELETE /api/interfaces/vlan", authMiddleware(csrfMiddleware(deleteVLAN)))
	mux.HandleFunc("POST /api/interfaces/ip", authMiddleware(csrfMiddleware(configureIP)))
	mux.HandleFunc("POST /api/interfaces/ipv6", authMiddleware(csrfMiddleware(configureIPv6)))
	mux.HandleFunc("POST /api/interfaces/state", authMiddleware(csrfMiddleware(setInterfaceState)))
	mux.HandleFunc("GET /api/interfaces/metadata", authMiddleware(getInterfaceMetadata))
	mux.HandleFunc("POST /api/interfaces/label", authMiddleware(csrfMiddleware(setInterfaceLabel)))

	// Bridge management
	mux.HandleFunc("GET /api/bridges", authMiddleware(getBridges))
	mux.HandleFunc("POST /api/bridges", authMiddleware(csrfMiddleware(createBridge)))
	mux.HandleFunc("DELETE /api/bridges", authMiddleware(csrfMiddleware(deleteBridge)))
	mux.HandleFunc("POST /api/bridges/member", authMiddleware(csrfMiddleware(addBridgeMember)))
	mux.HandleFunc("DELETE /api/bridges/member", authMiddleware(csrfMiddleware(removeBridgeMember)))

	// Bond management (Link Bonding / LACP)
	mux.HandleFunc("GET /api/bonds", authMiddleware(getBonds))
	mux.HandleFunc("POST /api/bonds", authMiddleware(csrfMiddleware(createBond)))
	mux.HandleFunc("DELETE /api/bonds", authMiddleware(csrfMiddleware(deleteBond)))
	mux.HandleFunc("POST /api/bonds/member", authMiddleware(csrfMiddleware(addBondMember)))
	mux.HandleFunc("DELETE /api/bonds/member", authMiddleware(csrfMiddleware(removeBondMember)))

	// Traffic Control / QoS
	mux.HandleFunc("GET /api/qos", authMiddleware(getQoSConfig))
	mux.HandleFunc("POST /api/qos", authMiddleware(csrfMiddleware(updateQoSConfig)))
	mux.HandleFunc("DELETE /api/qos", authMiddleware(csrfMiddleware(deleteQoSConfig)))

	// Diagnostics
	mux.HandleFunc("POST /api/tools/ping", authMiddleware(csrfMiddleware(handlePing)))
	mux.HandleFunc("POST /api/tools/traceroute", authMiddleware(csrfMiddleware(handleTraceroute)))
	mux.HandleFunc("GET /api/system/logs", authMiddleware(handleSystemLogs))
	mux.HandleFunc("GET /api/system/logs/stream", authMiddleware(handleLiveLogsStream))
	mux.HandleFunc("POST /api/diagnostics/tcpdump", authMiddleware(csrfMiddleware(handlePacketCapture)))
	mux.HandleFunc("POST /api/diagnostics/speedtest", authMiddleware(csrfMiddleware(handleSpeedTest)))
	mux.HandleFunc("GET /api/diagnostics/speedtest/history", authMiddleware(getSpeedTestHistory))

	// Wake-on-LAN
	mux.HandleFunc("POST /api/wol/wake", authMiddleware(csrfMiddleware(handleWakeOnLAN)))
	mux.HandleFunc("GET /api/wol/devices", authMiddleware(handleGetWoLDevices))
	mux.HandleFunc("POST /api/wol/devices", authMiddleware(csrfMiddleware(handleSaveWoLDevice)))
	mux.HandleFunc("DELETE /api/wol/devices", authMiddleware(csrfMiddleware(handleDeleteWoLDevice)))

	// GeoBlocking
	mux.HandleFunc("GET /api/geoblocking/config", authMiddleware(handleGetGeoBlockingConfig))
	mux.HandleFunc("POST /api/geoblocking/config", authMiddleware(csrfMiddleware(handleUpdateGeoBlockingConfig)))
	mux.HandleFunc("POST /api/geoblocking/download", authMiddleware(csrfMiddleware(handleDownloadCountryIPList)))

	// Suricata (IDS/IPS)
	mux.HandleFunc("GET /api/suricata/ips", authMiddleware(handleSuricataIPS))
	mux.HandleFunc("POST /api/suricata/ips", authMiddleware(csrfMiddleware(handleSuricataIPS)))
	mux.HandleFunc("GET /api/suricata/app-control", authMiddleware(handleSuricataAppControl))
	mux.HandleFunc("POST /api/suricata/app-control", authMiddleware(csrfMiddleware(handleSuricataAppControl)))

	// Traffic History
	mux.HandleFunc("GET /api/traffic/history", authMiddleware(getTrafficHistory))
	mux.HandleFunc("GET /api/firewall", authMiddleware(getFirewallRules))
	mux.HandleFunc("POST /api/firewall", authMiddleware(csrfMiddleware(addFirewallRule)))
	mux.HandleFunc("DELETE /api/firewall", authMiddleware(csrfMiddleware(deleteFirewallRule)))
	mux.HandleFunc("POST /api/firewall/confirm", authMiddleware(csrfMiddleware(confirmFirewallChanges)))
	mux.HandleFunc("POST /api/firewall/cleanup", authMiddleware(csrfMiddleware(cleanupFirewallRules)))

	mux.HandleFunc("GET /api/firewall/status", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		configLock.RLock()
		enabled := config.FirewallEnabled
		configLock.RUnlock()
		configLock.RLock()
		prov := config.ProvisioningMode
		configLock.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{
			"enabled":           enabled,
			"kernel_active":     kernelHasTable("inet", "softrouter"),
			"provisioning_mode": prov,
		})
	}))

	mux.HandleFunc("POST /api/firewall/toggle", authMiddleware(csrfMiddleware(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			respondInvalidRequest(w, "Invalid request body")
			return
		}

		configLock.Lock()
		config.FirewallEnabled = req.Enabled
		if err := saveConfigLocked(); err != nil {
			configLock.Unlock()
			respondSystemError(w, ErrGenericInternalError, "Failed to save config", err)
			return
		}
		configLock.Unlock()

		if req.Enabled {
			if firewallManager != nil {
				firewallManager.ApplyFirewallRules(true)
			}
			logAuditEvent(getUsernameFromToken(r), "firewall.toggle", "firewall", "Enabled firewall", getClientIP(r), true)
		} else {
			// Never flush the whole ruleset: install the safe baseline instead
			// (stateful input drop on WAN, NAT and LAN->WAN forwarding intact).
			if firewallManager != nil {
				if err := firewallManager.ApplyFirewallRules(true); err != nil {
					log.Printf("[ERROR] Failed to apply baseline ruleset when disabling firewall: %v", err)
				}
			}
			logAuditEvent(getUsernameFromToken(r), "firewall.toggle", "firewall", "Disabled firewall", getClientIP(r), true)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"success": true, "enabled": req.Enabled})
	}))) // Watchdog confirmation
	mux.HandleFunc("GET /api/firewall/aliases", authMiddleware(handleFirewallAliases))
	mux.HandleFunc("POST /api/firewall/aliases", authMiddleware(csrfMiddleware(handleFirewallAliases)))
	mux.HandleFunc("PUT /api/firewall/aliases", authMiddleware(csrfMiddleware(handleFirewallAliases)))
	mux.HandleFunc("DELETE /api/firewall/aliases", authMiddleware(csrfMiddleware(handleFirewallAliases)))
	mux.HandleFunc("GET /api/services", authMiddleware(getServices))
	mux.HandleFunc("POST /api/services/control", authMiddleware(csrfMiddleware(controlService)))
	mux.HandleFunc("GET /api/traffic/stats", authMiddleware(getTrafficStats))

	mux.HandleFunc("GET /api/traffic/connections", authMiddleware(getActiveConnections))
	mux.HandleFunc("GET /api/traffic/devices", authMiddleware(getDeviceTraffic))
	mux.HandleFunc("GET /api/traffic/device", authMiddleware(getDeviceTrafficDetail))
	mux.HandleFunc("GET /api/security/suricata/alerts", authMiddleware(getSuricataAlerts))
	mux.HandleFunc("GET /api/security/crowdsec/decisions", authMiddleware(getCrowdSecDecisions))
	mux.HandleFunc("GET /api/security/stats", authMiddleware(getSecurityStats))
	mux.HandleFunc("GET /api/dns/stats", authMiddleware(getDNSStats))

	// DHCP Endpoints
	mux.HandleFunc("GET /api/dhcp/config", authMiddleware(getDHCPConfig))
	mux.HandleFunc("POST /api/dhcp/config", authMiddleware(csrfMiddleware(setDHCPConfig)))
	mux.HandleFunc("DELETE /api/dhcp/config", authMiddleware(csrfMiddleware(deleteDHCPConfig)))
	mux.HandleFunc("GET /api/dhcp/leases", authMiddleware(getDHCPLeases))
	mux.HandleFunc("POST /api/dhcp/static", authMiddleware(csrfMiddleware(addStaticLease)))

	// Parental Controls
	mux.HandleFunc("GET /api/parental/config", authMiddleware(getParentalConfigHandler))
	mux.HandleFunc("POST /api/parental/config", authMiddleware(csrfMiddleware(updateParentalConfigHandler)))

	// UPnP / NAT-PMP
	mux.HandleFunc("GET /api/upnp/config", authMiddleware(getUPnPConfigHandler))
	mux.HandleFunc("POST /api/upnp/config", authMiddleware(csrfMiddleware(updateUPnPConfigHandler)))

	// Device Metadata
	mux.HandleFunc("POST /api/devices/meta", authMiddleware(csrfMiddleware(updateDeviceMetaHandler)))
	
	mux.HandleFunc("DELETE /api/dhcp/static", authMiddleware(csrfMiddleware(removeStaticLease)))

	// Router Advertisement (IPv6 SLAAC)
	mux.HandleFunc("GET /api/ra/config", authMiddleware(getRAConfig))
	mux.HandleFunc("POST /api/ra/config", authMiddleware(csrfMiddleware(setRAConfig)))
	mux.HandleFunc("GET /api/ra/status", authMiddleware(getRAStatus))
	mux.HandleFunc("GET /api/network/clients", authMiddleware(getNetworkClients))

	// VPN Endpoints
	mux.HandleFunc("GET /api/vpn/clients", authMiddleware(listVPNClients))
	mux.HandleFunc("POST /api/vpn/clients", authMiddleware(csrfMiddleware(addVPNClient)))
	mux.HandleFunc("DELETE /api/vpn/clients", authMiddleware(csrfMiddleware(deleteVPNClient)))
	mux.HandleFunc("GET /api/vpn/download", authMiddleware(downloadVPNClient))

	// OpenVPN Client & PBR
	mux.HandleFunc("GET /api/vpn/client/status", authMiddleware(getVPNClientStatus))
	mux.HandleFunc("POST /api/vpn/client/config", authMiddleware(csrfMiddleware(uploadVPNClientConfig)))
	mux.HandleFunc("POST /api/vpn/client/control", authMiddleware(csrfMiddleware(controlVPNClient)))
	mux.HandleFunc("GET /api/vpn/client/policies", authMiddleware(getVPNPolicies))
	mux.HandleFunc("POST /api/vpn/client/policies", authMiddleware(csrfMiddleware(addVPNPolicy)))
	mux.HandleFunc("DELETE /api/vpn/client/policies", authMiddleware(csrfMiddleware(deleteVPNPolicy)))

	// OpenVPN Server
	mux.HandleFunc("GET /api/vpn/server-openvpn/status", authMiddleware(getOpenVPNServerStatus))
	mux.HandleFunc("POST /api/vpn/server-openvpn/setup", authMiddleware(csrfMiddleware(setupOpenVPNServer)))
	mux.HandleFunc("GET /api/vpn/server-openvpn/clients", authMiddleware(listOpenVPNClients))
	mux.HandleFunc("POST /api/vpn/server-openvpn/clients", authMiddleware(csrfMiddleware(createOpenVPNClient)))
	mux.HandleFunc("DELETE /api/vpn/server-openvpn/clients", authMiddleware(csrfMiddleware(deleteOpenVPNClient)))
	// Download .ovpn without CSRF (it's a GET with auth)
	mux.HandleFunc("GET /api/vpn/server-openvpn/download", authMiddleware(downloadOpenVPNClient))

	// VPN Endpoint configuration test
	mux.HandleFunc("GET /api/vpn/endpoint", authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		endpoint, err := getVPNEndpoint()
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   err.Error(),
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success":  true,
			"endpoint": endpoint,
			"dns":      resolveWireGuardDNS(),
		})
	}))

	// Port Forwarding
	mux.HandleFunc("GET /api/port-forwarding", authMiddleware(listPortForwardingRules))
	mux.HandleFunc("POST /api/port-forwarding", authMiddleware(csrfMiddleware(createPortForwardingRule)))
	mux.HandleFunc("PUT /api/port-forwarding", authMiddleware(csrfMiddleware(updatePortForwardingRuleHandler)))
	mux.HandleFunc("DELETE /api/port-forwarding", authMiddleware(csrfMiddleware(removePortForwardingRule)))

	// Guest / IoT access exceptions
	mux.HandleFunc("GET /api/guest-access", authRead(listGuestAccess))
	mux.HandleFunc("POST /api/guest-access", authWrite(createGuestAccessRule))
	mux.HandleFunc("PUT /api/guest-access", authWrite(updateGuestAccessRule))
	mux.HandleFunc("DELETE /api/guest-access", authWrite(deleteGuestAccessRule))
	mux.HandleFunc("PUT /api/guest-access/settings", authWrite(updateGuestSettings))

	// Device access (devices on isolated networks)
	mux.HandleFunc("GET /api/device-access", authRead(listDeviceAccess))
	mux.HandleFunc("GET /api/device-access/candidates", authRead(listDeviceCandidates))
	mux.HandleFunc("POST /api/device-access", authWrite(createDeviceAccess))
	mux.HandleFunc("PUT /api/device-access", authWrite(renameDeviceAccess))
	mux.HandleFunc("PUT /api/device-access/rules", authWrite(configureDeviceAccessHandler))
	mux.HandleFunc("GET /api/device-access/learn", authRead(getDeviceAccessLearnHandler))
	mux.HandleFunc("POST /api/device-access/learn", authWrite(startDeviceAccessLearnHandler))
	mux.HandleFunc("DELETE /api/device-access/learn", authWrite(stopDeviceAccessLearnHandler))
	mux.HandleFunc("POST /api/device-access/wake", authWrite(wakeDeviceAccessHandler))
	mux.HandleFunc("DELETE /api/device-access", authWrite(deleteDeviceAccess))

	// Routes (Static)
	mux.HandleFunc("GET /api/routes", authMiddleware(getRoutes))
	mux.HandleFunc("POST /api/routes", authMiddleware(csrfMiddleware(createRoute)))
	mux.HandleFunc("DELETE /api/routes", authMiddleware(csrfMiddleware(deleteRoute)))

	// Multi-WAN
	mux.HandleFunc("GET /api/wan", authMiddleware(getWANInterfaces))
	mux.HandleFunc("POST /api/wan", authMiddleware(csrfMiddleware(updateWANInterfaces)))

	// Dynamic Routing
	mux.HandleFunc("GET /api/routing/dynamic", authMiddleware(getDynamicRouting))
	mux.HandleFunc("POST /api/routing/dynamic", authMiddleware(csrfMiddleware(updateDynamicRouting)))

	// Notifications
	mux.HandleFunc("GET /api/notifications/config", authMiddleware(getNotificationConfig))
	mux.HandleFunc("POST /api/notifications/config", authMiddleware(csrfMiddleware(updateNotificationConfig)))
	mux.HandleFunc("POST /api/notifications/test", authMiddleware(csrfMiddleware(sendTestNotification)))

	// Metrics (Homepage JSON summary + Prometheus text format)
	mux.HandleFunc("GET /api/metrics/summary", authRead(getMetricsSummary))
	mux.HandleFunc("GET /metrics", authRead(getPrometheusMetrics))

	// Dynamic DNS (Cloudflare)
	mux.HandleFunc("GET /api/ddns/config", authRead(getDDNSConfigHandler))
	mux.HandleFunc("POST /api/ddns/config", authWrite(updateDDNSConfigHandler))
	mux.HandleFunc("POST /api/ddns/sync", authWrite(syncDDNSHandler))
	mux.HandleFunc("POST /api/ddns/verify", authWrite(verifyDDNSTokenHandler))

	// Network & Routing Commit-Confirm Rollback
	mux.HandleFunc("GET /api/network/checkpoint", authRead(getNetworkCheckpointHandler))
	mux.HandleFunc("POST /api/network/checkpoint", authWrite(createNetworkCheckpointHandler))
	mux.HandleFunc("POST /api/network/confirm", authWrite(confirmNetworkCheckpointHandler))
	mux.HandleFunc("POST /api/network/rollback", authWrite(rollbackNetworkCheckpointHandler))

	// Interface Scheduling
	mux.HandleFunc("GET /api/schedules", authMiddleware(getSchedules))
	mux.HandleFunc("POST /api/schedules", authMiddleware(csrfMiddleware(createSchedule)))
	mux.HandleFunc("PUT /api/schedules", authMiddleware(csrfMiddleware(updateSchedule)))
	mux.HandleFunc("DELETE /api/schedules", authMiddleware(csrfMiddleware(deleteSchedule)))

	// Start Background Services
	go func() {
		// Wait a bit for network to settle then apply routes
		time.Sleep(5 * time.Second)
		initRoutes()
		initWANManager()
		initDynamicRouting()
		initScheduler()
		initDDNS()

		if isFirstBoot() && needsWANConfiguration() {
			ensureFallbackNetwork()
		}
	}()

	// SPA Static File Server
	// Serve from /var/www/softrouter/html
	staticDir := "/var/www/softrouter/html"
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// If path starts with /api/, it should have been caught by mux already,
		// but we add this for safety if adding new routes.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}

		// SECURITY: Prevent path traversal outside staticDir
		cleanPath := filepath.Join(staticDir, filepath.Clean(r.URL.Path))
		if !strings.HasPrefix(cleanPath, staticDir) {
			http.NotFound(w, r)
			return
		}

		_, err := os.Stat(cleanPath)
		if os.IsNotExist(err) || r.URL.Path == "/" || r.URL.Path == "/index.html" {
			// Never cache index.html so browser reloads always pick up new hashed Vite bundles
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
			http.ServeFile(w, r, filepath.Join(staticDir, "index.html"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.FileServer(http.Dir(staticDir)).ServeHTTP(w, r)
	})

	handler := enableCORS(expensiveOpsMiddleware(wrappedMux))

	// Load TLS configuration
	configLock.RLock()
	tlsPort := config.TLS.Port
	certFile := config.TLS.CertFile
	keyFile := config.TLS.KeyFile
	configLock.RUnlock()

	// Set default TLS port if not configured
	if tlsPort == "" {
		tlsPort = ":443"
	}

	// Ensure TLS certificates exist (auto-generate if missing)
	certFile, keyFile, err := ensureTLSCertificates(certFile, keyFile)
	if err != nil {
		log.Fatalf("CRITICAL: Failed to ensure TLS certificates: %v", err)
	}

	// Single security-header middleware (runs before and cannot be overwritten by CORS)
	secureHandler := securityHeadersMiddleware(handler)

	log.Printf("Starting HTTPS server on %s", tlsPort)

	// Start HTTP redirect server on :8080 (redirect only — no API traffic)
	go func() {
		redirectMux := http.NewServeMux()
		redirectMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			// Extract host without port, then validate it. Never reflect an
			// unvalidated Host header into a Location redirect.
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if !hostHeaderAllowed(r.Host) || validateHostOrIP(strings.Trim(host, "[]")) != nil {
				configLock.RLock()
				fallback := ""
				for _, a := range config.AllowedHosts {
					fallback = a
					break
				}
				configLock.RUnlock()
				if fallback == "" {
					http.Error(w, "Bad request", http.StatusBadRequest)
					return
				}
				host = fallback
			}

			// Build HTTPS URL
			target := "https://" + host
			if tlsPort != ":443" {
				target += tlsPort
			}
			target += r.URL.Path
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}

			http.Redirect(w, r, target, http.StatusMovedPermanently)
		})
		log.Println("Starting HTTP->HTTPS redirect server on :8080")
		redirectServer := &http.Server{
			Addr:         ":8080",
			Handler:      redirectMux,
			ReadTimeout:  10 * time.Second,
			WriteTimeout: 10 * time.Second,
			IdleTimeout:  120 * time.Second,
		}
		if err := redirectServer.ListenAndServe(); err != nil {
			log.Printf("HTTP redirect server failed: %v", err)
		}
	}()

	// Start HTTPS server (always — no HTTP fallback)
	secureServer := &http.Server{
		Addr:         tlsPort,
		Handler:      secureHandler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 120 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	log.Fatal(secureServer.ListenAndServeTLS(certFile, keyFile))
}
