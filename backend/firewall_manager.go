package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ownedTablesResetScript idempotently removes the tables SoftRouter owns. It is
// prepended to every ruleset/rollback so applying is a replace, never an append,
// and tables belonging to Docker, CrowdSec, miniupnpd etc. are never touched.
const ownedTablesResetScript = "table inet softrouter\ndelete table inet softrouter\ntable ip softrouter_nat\ndelete table ip softrouter_nat\n"

// snapshotOwnedTables captures only SoftRouter's own tables for rollback.
func snapshotOwnedTables() []byte {
	var snap []byte
	for _, t := range [][2]string{{"inet", "softrouter"}, {"ip", "softrouter_nat"}} {
		if out, err := runPrivilegedOutput("nft", "list", "table", t[0], t[1]); err == nil {
			snap = append(snap, out...)
			snap = append(snap, '\n')
		}
	}
	return snap
}

// FirewallManager handles the generation and application of NFTables rules
type FirewallManager struct {
	mu sync.Mutex
}

var firewallManager = &FirewallManager{}

// InitFirewallManager initializes the manager
// Note: Table creation is handled by generateFullRuleset, not here
func InitFirewallManager() {
	// Enable route_localnet to allow DNAT to 127.0.0.1
	// This is critical for the security model where we bind to localhost but DNAT from LAN/WAN
	if err := runPrivileged("sysctl", "-w", "net.ipv4.conf.all.route_localnet=1"); err != nil {
		fmt.Printf("WARNING: Failed to set route_localnet on all interfaces: %v\n", err)
	}
	if err := runPrivileged("sysctl", "-w", "net.ipv4.conf.default.route_localnet=1"); err != nil {
		fmt.Printf("WARNING: Failed to set route_localnet on default interface: %v\n", err)
	}
}

// ApplyFirewallRules regenerates and applies all firewall rules ATOMICALLY
// When skipWatchdog is true, the watchdog rollback timer is not started.
// This should be true for boot-time initialization (where there's no user to confirm)
// and false for manual changes via the dashboard (where rollback safety is needed).
func (fm *FirewallManager) ApplyFirewallRules(skipWatchdog bool) error {
	fm.mu.Lock()
	defer fm.mu.Unlock()

	fmt.Println("Regenerating NFTables Ruleset (Atomic Mode)...")

	// 1. Load Context
	configLock.RLock()
	cfg := config
	configLock.RUnlock()

	pfRules := GetPortForwardingRules()

	// 2. Determine Interface Groups (with robust auto-discovery fallbacks)
	wanInterfaces, lanInterfaces, guestInterfaces, err := classifyFirewallInterfaces()
	if err != nil {
		return err
	}

	fmt.Printf("[FIREWALL] Active WAN Interfaces: %v | Active LAN Interfaces: %v | Guest Interfaces: %v\n", wanInterfaces, lanInterfaces, guestInterfaces)

	// 4. Generate complete ruleset as text
	cfg.GuestSettings = GetGuestSettings()
	ruleset, err := fm.generateFullRulesetGuest(wanInterfaces, lanInterfaces, guestInterfaces, GetGuestAllowRules(), cfg, pfRules)
	if err != nil {
		return fmt.Errorf("Failed to generate ruleset: %v", err)
	}

	// 5. Snapshot current ruleset for rollback (only needed if watchdog is active)
	var snapshot []byte
	if !skipWatchdog {
		snapshot = snapshotOwnedTables()
		if len(snapshot) == 0 {
			snapshot = nil // nothing of ours loaded yet, nothing to roll back to
		}
	}

	// 6. Write ruleset to temp file
	tmpfile, err := os.CreateTemp("", "softrouter-*.nft")
	if err != nil {
		return fmt.Errorf("Failed to create temp file: %v", err)
	}
	tmpPath := tmpfile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpfile.WriteString(ruleset); err != nil {
		return fmt.Errorf("Failed to write ruleset: %v", err)
	}
	if err := tmpfile.Close(); err != nil {
		return fmt.Errorf("Failed to close temp file: %v", err)
	}

	// Validate with nft -c (check mode)
	fmt.Println("Validating ruleset syntax...")
	validateOutput, validateErr := runPrivilegedCombinedOutput("nft", "-c", "-f", tmpPath)

	if validateErr != nil {
		log.Printf("NFTables validation FAILED - invalid ruleset:\n%s", ruleset)
		log.Printf("NFT validation error output:\n%s", string(validateOutput))
		return fmt.Errorf("nftables validation failed: %v", validateErr)
	}

	// 8. Install dead-man switch (emergency access protection)
	if err := installDeadManSwitch(lanInterfaces); err != nil {
		fmt.Printf("Warning: Could not install dead-man switch: %v\n", err)
	}

	// 9. Apply atomically via nft -f
	fmt.Printf("Applying ruleset from %s...\n", tmpfile.Name())
	if output, err := runPrivilegedCombinedOutput("nft", "-f", tmpfile.Name()); err != nil {
		fmt.Printf("ERROR: Failed to apply ruleset: %v\nOutput: %s\n", err, string(output))

		// Rollback if we have a snapshot
		if snapshot != nil {
			fmt.Println("Attempting rollback...")
			rollbackFile, err := os.CreateTemp("", "softrouter-rollback-*.nft")
			if err != nil {
				fmt.Printf("ERROR: Failed to create rollback temp file: %v\n", err)
			} else if rollbackFile != nil {
				if _, err := rollbackFile.Write(append([]byte(ownedTablesResetScript+"\n"), snapshot...)); err != nil {
					fmt.Printf("ERROR: Failed to write rollback file: %v\n", err)
				}
				if err := rollbackFile.Close(); err != nil {
					fmt.Printf("WARNING: Failed to close rollback file: %v\n", err)
				}
				if err := runPrivileged("nft", "-f", rollbackFile.Name()); err != nil {
					fmt.Printf("ERROR: Rollback failed: %v\n", err)
				} else {
					fmt.Println("Rollback completed successfully")
				}
				if err := os.Remove(rollbackFile.Name()); err != nil {
					fmt.Printf("WARNING: Failed to remove rollback file: %v\n", err)
				}
				fmt.Println("Rollback completed")
			}
		}

		return fmt.Errorf("Firewall apply failed: %v", err)
	}

	// 10. Remove dead-man switch (rules applied successfully)
	if err := removeDeadManSwitch(); err != nil {
		fmt.Printf("WARNING: Failed to remove dead-man switch: %v\n", err)
	}

	// 11. Start watchdog timer (user must confirm or rollback occurs)
	// Skip on boot-time initialization where there's no user to confirm
	if !skipWatchdog && snapshot != nil {
		if err := startWatchdogTimer(string(snapshot)); err != nil {
			fmt.Printf("Warning: Could not start watchdog timer: %v\n", err)
		}
	}

	// 12. Save known-good snapshot for boot-safe fallback
	if err := saveKnownGoodSnapshot(ruleset); err != nil {
		fmt.Printf("Warning: Could not save known-good snapshot: %v\n", err)
	}

	// 13. Sync to /etc/nftables.conf for boot-time persistence
	// This ensures nftables.service restores the correct rules at boot,
	// preventing the duplication issue while maintaining boot resilience
	if err := syncToNftablesConf(ruleset); err != nil {
		fmt.Printf("Warning: Could not sync to /etc/nftables.conf: %v\n", err)
		fmt.Println("    Rules were applied successfully but may not persist across reboots")
	}

	fmt.Println("✓ Firewall rules applied successfully (atomic)")
	if !skipWatchdog {
		fmt.Println("⚠️  You have 60 seconds to confirm changes via WebUI or rules will rollback")
	} else {
		fmt.Println("ℹ️  Boot-time initialization — watchdog skipped, rules are permanent")
	}
	return nil
}

// generateFullRuleset creates a complete nftables configuration as text, with
// no isolated guest interfaces. Kept for callers/tests that predate guest support.
func (fm *FirewallManager) generateFullRuleset(wanInterfaces, lanInterfaces []string, cfg Config, pfRules []PortForwardingRule) (string, error) {
	return fm.generateFullRulesetGuest(wanInterfaces, lanInterfaces, nil, nil, cfg, pfRules)
}

// classifyFirewallInterfaces groups live system interfaces into WAN, LAN, and Guest/IoT lists.
func classifyFirewallInterfaces() (wanInterfaces, lanInterfaces, guestInterfaces []string, err error) {
	metaStore, mErr := loadInterfaceMetadata()
	if mErr != nil {
		fmt.Printf("Warning: Failed to load interface metadata: %v\n", mErr)
		metaStore = &InterfaceMetadataStore{Metadata: make(map[string]InterfaceMetadata)}
	}
	inList := func(list []string, item string) bool {
		for _, v := range list {
			if v == item {
				return true
			}
		}
		return false
	}
	for iface, meta := range metaStore.Metadata {
		if strings.EqualFold(meta.Label, "WAN") || strings.EqualFold(meta.Label, "Internet") {
			if !inList(wanInterfaces, iface) {
				wanInterfaces = append(wanInterfaces, iface)
			}
		} else if isGuestLabel(meta.Label) {
			if interfaceExists(iface) && !inList(guestInterfaces, iface) {
				guestInterfaces = append(guestInterfaces, iface)
			}
		} else if strings.EqualFold(meta.Label, "LAN") || strings.EqualFold(meta.Label, "Bridge") {
			if interfaceExists(iface) && !inList(lanInterfaces, iface) {
				lanInterfaces = append(lanInterfaces, iface)
			}
		}
	}
	wanLock.RLock()
	for _, wIface := range wanStore.Interfaces {
		if wIface.Interface != "" && !inList(wanInterfaces, wIface.Interface) {
			wanInterfaces = append(wanInterfaces, wIface.Interface)
		}
	}
	wanLock.RUnlock()
	if defWan, gErr := getDefaultGatewayInterface(); gErr == nil && defWan != "" && !inList(wanInterfaces, defWan) {
		fmt.Printf("Auto-detected default gateway WAN interface: %s\n", defWan)
		wanInterfaces = append(wanInterfaces, defWan)
	}
	sysIfaces, _ := net.Interfaces()
	if len(wanInterfaces) == 0 {
		for _, sysIface := range sysIfaces {
			name := sysIface.Name
			if name == "lo" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "docker") {
				continue
			}
			if name == "eth0" || strings.HasPrefix(name, "wan") || strings.HasPrefix(name, "enp") {
				wanInterfaces = append(wanInterfaces, name)
				break
			}
		}
	}
	for _, sysIface := range sysIfaces {
		name := sysIface.Name
		if name == "lo" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") {
			continue
		}
		if inList(wanInterfaces, name) || inList(guestInterfaces, name) {
			continue
		}
		if !inList(lanInterfaces, name) {
			lanInterfaces = append(lanInterfaces, name)
		}
	}
	if len(wanInterfaces) == 0 {
		return nil, nil, nil, fmt.Errorf("CRITICAL: No WAN interfaces detected or defined. Refusing to apply firewall rules")
	}
	return wanInterfaces, lanInterfaces, guestInterfaces, nil
}

// generateFullRulesetGuest creates a complete nftables configuration as text.
// guestInterfaces are isolated (Guest/IoT): DHCP+DNS to the router, internet
// access, and the explicit guestAllow exceptions, nothing else.
func (fm *FirewallManager) generateFullRulesetGuest(wanInterfaces, lanInterfaces, guestInterfaces []string, guestAllow []GuestAllowRule, cfg Config, pfRules []PortForwardingRule) (string, error) {
	return fm.generateFullRulesetWithDevices(wanInterfaces, lanInterfaces, guestInterfaces, guestAllow, getAccessDevicesSnapshot(), collectSourceCIDRs(lanInterfaces), cfg, pfRules)
}

func (fm *FirewallManager) generateFullRulesetWithDevices(wanInterfaces, lanInterfaces, guestInterfaces []string, guestAllow []GuestAllowRule, accessDevices []AccessDevice, sourceCIDRs map[string]string, cfg Config, pfRules []PortForwardingRule) (string, error) {
	return fm.generateFullRulesetWithDevicesV6(wanInterfaces, lanInterfaces, guestInterfaces, guestAllow, accessDevices, sourceCIDRs, collectInterfaceIPv6CIDRs(lanInterfaces), collectInterfaceIPv6CIDRs(guestInterfaces), cfg, pfRules)
}

func (fm *FirewallManager) generateFullRulesetWithDevicesV6(wanInterfaces, lanInterfaces, guestInterfaces []string, guestAllow []GuestAllowRule, accessDevices []AccessDevice, sourceCIDRs, sourceV6CIDRs, guestV6CIDRs map[string]string, cfg Config, pfRules []PortForwardingRule) (string, error) {
	var b strings.Builder

	// Flush all existing kernel rulesets first to guarantee zero stale rules or tables
	// Only touch tables SoftRouter owns. Never `flush ruleset`: that would wipe
	// Docker, CrowdSec, miniupnpd and any other tool's tables.
	// "add" then "delete" is the idempotent nft idiom (no error if absent) and
	// the whole file is applied atomically in a single transaction.
	b.WriteString("# SoftRouter Managed Ruleset - scoped to owned tables\n")
	b.WriteString(ownedTablesResetScript + "\n")

	// Validate everything that gets interpolated into the ruleset
	for _, n := range append(append(append([]string{}, wanInterfaces...), lanInterfaces...), guestInterfaces...) {
		if !isValidInterfaceName(n) {
			return "", fmt.Errorf("refusing to generate ruleset: invalid interface name %q", n)
		}
		if err := sanitizeNFTValue(n); err != nil {
			return "", fmt.Errorf("refusing to generate ruleset: interface %q: %v", n, err)
		}
	}
	baseline := !cfg.FirewallEnabled && !cfg.ProvisioningMode

	// Load and generate alias defines
	aliasStore, err := loadFirewallAliases()
	if err != nil {
		fmt.Printf("Warning: Failed to load firewall aliases: %v\n", err)
	} else if len(aliasStore.Aliases) > 0 {
		b.WriteString(generateAliasDefines(aliasStore.Aliases))
	}

	// Load and generate geoblocking defines & chain
	var geoConfig *GeoBlockingConfig
	var geoChain string
	if !baseline {
		loadedGeo, gErr := loadGeoBlockingConfig()
		if gErr != nil {
			fmt.Printf("Warning: Failed to load geoblocking config: %v\n", gErr)
		} else if loadedGeo.Enabled && len(activeGeoCountries(loadedGeo)) > 0 {
			geoDefines, dErr := generateGeoBlockingDefines(loadedGeo)
			if dErr != nil {
				fmt.Printf("Warning: Failed to generate geoblocking defines: %v\n", dErr)
			} else if geoDefines != "" {
				geoChain = generateGeoBlockingChain(loadedGeo)
				if geoChain != "" {
					geoConfig = loadedGeo
					b.WriteString(geoDefines)
				}
			}
		}
	}
	geoActive := geoConfig != nil && geoChain != ""

	wanMatch := ""
	if len(wanInterfaces) == 1 {
		wanMatch = fmt.Sprintf("iifname \"%s\" ", wanInterfaces[0])
	} else if len(wanInterfaces) > 1 {
		quoted := make([]string, len(wanInterfaces))
		for i, w := range wanInterfaces {
			quoted[i] = fmt.Sprintf("\"%s\"", w)
		}
		wanMatch = fmt.Sprintf("iifname { %s } ", strings.Join(quoted, ", "))
	}

	// ===== INET FILTER TABLE =====
	b.WriteString("table inet softrouter {\n")

	// INPUT Chain - DEFAULT DROP
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter; policy drop;\n\n")

	// Accept loopback
	b.WriteString("    iif lo accept\n")

	// In blocklist mode, drop explicitly blocked WAN sources early (before established/related)
	if geoActive && geoConfig.Mode == "blocklist" {
		b.WriteString(fmt.Sprintf("    %sjump geoblock comment \"GeoBlocking input\"\n", wanMatch))
	}

	// Accept established/related
	b.WriteString("    ct state established,related accept\n")

	// In allowlist mode, filter only NEW inbound WAN connections after established/related
	// so outbound router connections (apt, NTP, DoT, ipdeny updates) keep receiving replies.
	if geoActive && geoConfig.Mode == "allowlist" {
		b.WriteString(fmt.Sprintf("    %sct state new jump geoblock comment \"GeoBlocking input\"\n", wanMatch))
	}

	// Drop invalid
	b.WriteString("    ct state invalid drop\n")

	// Accept ICMP
	b.WriteString("    ip protocol icmp accept\n")
	b.WriteString("    ip6 nexthdr icmpv6 accept\n")

	// SSH and DNS: LAN always; WAN only during provisioning or explicit opt-in.
	for _, lan := range lanInterfaces {
		b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport 22 accept comment \"SSH (LAN)\"\n", lan))
		b.WriteString(fmt.Sprintf("    iifname \"%s\" udp dport 53 accept comment \"DNS (LAN)\"\n", lan))
		b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport 53 accept comment \"DNS (LAN)\"\n", lan))
	}
	if cfg.ProvisioningMode || cfg.AllowWANSSH {
		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport 22 accept comment \"WAN SSH (provisioning/opt-in)\"\n", wan))
		}
	}
	if cfg.ProvisioningMode || cfg.AllowWANDNS {
		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" udp dport 53 accept comment \"WAN DNS (provisioning/opt-in)\"\n", wan))
			b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport 53 accept comment \"WAN DNS (provisioning/opt-in)\"\n", wan))
		}
	}
	// WireGuard peers are the admin's own devices: treat wg0 like a LAN interface
	// for traffic to the router itself.
	if cfg.WireGuardEnabled() {
		b.WriteString("    iifname \"wg0\" accept comment \"WireGuard peers (trusted)\"\n")
	}
	// OpenVPN server listener (only if the server has been set up)
	if ok, _ := managedPathExists(ovpnServerDir + "/server.conf"); ok {
		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" udp dport %d accept comment \"OpenVPN server\"\n", wan, ovpnPort))
		}
	}
	// WireGuard listener (previously never opened on the input chain)
	if cfg.WireGuardEnabled() {
		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" udp dport 51820 accept comment \"WireGuard\"\n", wan))
		}
	}

	// Guest/IoT interfaces: DHCP + DNS only, plus scoped device discovery replies (no trust)
	writeDeviceAccessInputRules(&b, lanInterfaces, guestInterfaces, sourceCIDRs, accessDevices, liveDeviceEnv{}.Label)
	writeGuestInputRules(&b, guestInterfaces)

	// Accept all from LAN interfaces
	for _, lan := range lanInterfaces {
		if lan == "wg0" && cfg.WireGuardEnabled() {
			continue // already accepted above as "WireGuard peers (trusted)"
		}
		b.WriteString(fmt.Sprintf("    iifname \"%s\" accept comment \"LAN trust\"\n", lan))
	}

	// Accept DNAT'd connections from WAN (for WebUI access)
	if !baseline {
		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" ct status dnat accept comment \"WAN DNAT\"\n", wan))
		}
	}

	// Log dropped packets (rate-limited for debugging)
	b.WriteString("    limit rate 5/minute burst 10 packets log prefix \"[INPUT DROP] \"\n")

	// Everything else from WAN is dropped by default policy

	b.WriteString("  }\n\n")

	// FORWARD Chain - DEFAULT DROP
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority filter; policy drop;\n\n")

	// Parental Controls - Block specific devices
	blockedMACs := GetActiveBlockedMACs()
	if len(blockedMACs) > 0 {
		b.WriteString("    # Parental Controls Blocks\n")
		for _, rawMAC := range blockedMACs {
			mac, merr := validateMAC(rawMAC)
			if merr != nil {
				log.Printf("WARNING: skipping invalid blocked MAC %q", rawMAC)
				continue
			}
			b.WriteString(fmt.Sprintf("    ether saddr %s drop comment \"Parental Control Block\"\n", mac))
		}
		b.WriteString("\n")
	}

	// Suricata IPS Queue
	if cfg.IPSEnabled && !baseline {
		b.WriteString("    queue num 0 bypass comment \"suricata-ips\"\n\n")
	}

	// Accept established/related
	b.WriteString("    ct state established,related accept\n")

	// GeoBlocking for forwarded WAN traffic (e.g., port forwards); established LAN->WAN replies are already accepted above
	if geoActive {
		b.WriteString(fmt.Sprintf("    %sct state new jump geoblock comment \"GeoBlocking forward\"\n", wanMatch))
	}

	// Accept ICMPv6 (required for IPv6 routing and neighbor discovery)
	b.WriteString("    ip6 nexthdr icmpv6 accept\n")

	// Allow LAN -> WAN
	for _, lan := range lanInterfaces {
		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" accept comment \"LAN to WAN\"\n", lan, wan))
		}
	}

	// Guest/IoT -> explicit exceptions, then WAN. Never guest -> LAN or LAN -> guest
	// except scoped per-device access rules (e.g. Roku control TCP 8060).
	writeGuestDNSBlocks(&b, guestInterfaces, cfg.GuestSettings)
	writeDeviceAccessForwardRulesWithV6(&b, lanInterfaces, guestInterfaces, sourceCIDRs, sourceV6CIDRs, guestV6CIDRs, accessDevices, liveDeviceEnv{}.Label)
	writeGuestForwardRules(&b, guestInterfaces, wanInterfaces, guestAllow)

	// Allow LAN -> LAN (Inter-LAN and Inter-Bridge routing)
	for _, lan1 := range lanInterfaces {
		for _, lan2 := range lanInterfaces {
			if lan1 != lan2 {
				b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" accept comment \"LAN to LAN\"\n", lan1, lan2))
			}
		}
	}

	// WireGuard peers may reach LAN and (full tunnel) the internet
	if cfg.WireGuardEnabled() {
		b.WriteString("    iifname \"wg0\" accept comment \"WireGuard peers to LAN/WAN\"\n")
	}

	// Allow port forwarding (WAN -> LAN via DNAT) - INTERFACE SCOPED
	if !baseline {
		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" ct status dnat accept comment \"Port forwarding\"\n", wan))
		}
	}

	// Device Access learn-mode flow capture (temporary, auto-expiring, scoped to active sessions)
	writeDeviceAccessLearnRules(&b, lanInterfaces, guestInterfaces, sourceCIDRs, accessDevices, activeLearnSessionsSnapshot(time.Now()))

	// Log dropped packets (rate-limited for debugging)
	b.WriteString("    limit rate 5/minute burst 10 packets log prefix \"[FORWARD DROP] \"\n")

	b.WriteString("  }\n")
	if geoActive {
		b.WriteString("\n" + geoChain)
	}
	b.WriteString("}\n\n")

	// ===== IP NAT TABLE =====
	// Note: IPv6 NAT is intentionally not implemented as it's typically not needed
	// for IPv6 deployments which use direct routing. If IPv6 NAT is required in
	// the future, a separate 'table ip6 nat' section would be added here.
	b.WriteString("table ip softrouter_nat {\n")

	// PREROUTING Chain
	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat; policy accept;\n\n")

	// Guest/IoT DNS enforcement (opt-in): send their DNS to the router.
	writeGuestDNSRedirect(&b, guestInterfaces, cfg.GuestSettings)

	// Device Access WoL relay: catch unicast UDP 7/9 aimed at sleeping IoT devices so discovery turns them into L2 broadcasts.
	writeDeviceAccessWoLRedirect(&b, lanInterfaces, guestInterfaces, sourceCIDRs, accessDevices, liveDeviceEnv{}.Label)

	// LAN Access to WebUI (DNAT to localhost)
	// IMPORTANT: Use "fib daddr type local" to only match traffic destined for the
	// router's own IP addresses. Without this, ALL port 80/443 traffic from LAN clients
	// (including traffic to external websites) gets redirected to the dashboard.
	for _, lan := range lanInterfaces {
		b.WriteString(fmt.Sprintf("    iifname \"%s\" fib daddr type local tcp dport 80 dnat to 127.0.0.1:8080 comment \"LAN WebUI HTTP redirect\"\n", lan))
		targetHTTPS := "443"
		if cfg.TLS.Port != "" {
			tp, perr := validatePortString(cfg.TLS.Port)
			if perr != nil {
				return "", fmt.Errorf("invalid TLS port in config: %v", perr)
			}
			targetHTTPS = strconv.Itoa(tp)
		}
		b.WriteString(fmt.Sprintf("    iifname \"%s\" fib daddr type local tcp dport %s dnat to 127.0.0.1:%s comment \"LAN WebUI HTTPS\"\n",
			lan, targetHTTPS, targetHTTPS))
	}

	// Port Forwarding Rules
	for _, rule := range pfRules {
		if !rule.Enabled || baseline {
			continue
		}
		if err := validatePortForwardingRuleFields(rule); err != nil {
			log.Printf("WARNING: Skipping invalid port forwarding rule: %v", err)
			continue
		}
		proto := rule.Protocol
		if proto == "" {
			proto = "tcp"
		}
		dnatTarget := fmt.Sprintf("%s:%d", rule.InternalIP, rule.InternalPort)

		for _, wan := range wanInterfaces {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" %s dport %d dnat to %s comment \"PF: %s\"\n",
				wan, proto, rule.ExternalPort, dnatTarget, sanitizeComment(rule.Description)))
		}
	}

	// WAN Access to WebUI (if enabled)
	if cfg.WebAccess.AllowWAN && !baseline {
		httpPort := cfg.WebAccess.WANPortHTTP
		if httpPort == 0 {
			httpPort = 980
		}
		httpsPort := cfg.WebAccess.WANPortHTTPS
		if httpsPort == 0 {
			httpsPort = 9443
		}

		targetHTTPS := "443"
		if cfg.TLS.Port != "" {
			tp, perr := validatePortString(cfg.TLS.Port)
			if perr != nil {
				return "", fmt.Errorf("invalid TLS port in config: %v", perr)
			}
			targetHTTPS = strconv.Itoa(tp)
		}

		for _, wan := range wanInterfaces {
			if httpPort > 0 {
				b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport %d dnat to 127.0.0.1:8080 comment \"WAN WebUI HTTP redirect\"\n",
					wan, httpPort))
			}
			if httpsPort > 0 {
				b.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport %d dnat to 127.0.0.1:%s comment \"WAN WebUI HTTPS\"\n",
					wan, httpsPort, targetHTTPS))
			}
		}
	}

	b.WriteString("  }\n\n")

	// POSTROUTING Chain
	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n\n")

	// Masquerade LAN -> WAN
	for _, wan := range wanInterfaces {
		b.WriteString(fmt.Sprintf("    oifname \"%s\" masquerade comment \"NAT\"\n", wan))
	}

	// Hairpin NAT
	// Try configured subnet first, then auto-detect from LAN interfaces
	subnet := cfg.ProtectedSubnet
	if subnet == "" && len(lanInterfaces) > 0 {
		// Fallback: try to detect subnet from first LAN interface
		// This is a best-effort attempt for unconfigured systems
		fmt.Println("Warning: ProtectedSubnet not configured, hairpin NAT may not work optimally")
	}
	if subnet != "" {
		if _, _, cerr := net.ParseCIDR(subnet); cerr != nil {
			return "", fmt.Errorf("invalid protected subnet %q: %v", subnet, cerr)
		}
		b.WriteString(fmt.Sprintf("    ip saddr %s ip daddr %s masquerade comment \"Hairpin NAT\"\n",
			subnet, subnet))
	}

	b.WriteString("  }\n")
	b.WriteString("}\n")

	// Inject control plane protection into the ruleset
	ruleset := b.String()
	ruleset = injectControlPlaneProtectionV2(ruleset, cfg, wanInterfaces)

	return ruleset, nil
}


// sanitizeComment strips everything but a conservative character set so a
// user-supplied description can never terminate the quoted nft comment.
func sanitizeComment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == ' ' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}
