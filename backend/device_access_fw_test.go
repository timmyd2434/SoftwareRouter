package main

import (
	"os"
	"strings"
	"testing"
)

func TestDeviceAccessFirewallRulesForRoku(t *testing.T) {
	fm := &FirewallManager{}
	devices := []AccessDevice{
		{
			MAC:            "aa:bb:cc:00:00:01",
			Interface:      "eno1.20",
			ReservedIP:     "192.168.20.91",
			Enabled:        true,
			Features:       []string{"roku"},
			SourceNetworks: []string{"br0"},
		},
		{
			// Disabled device must emit zero rules.
			MAC:            "aa:bb:cc:00:00:02",
			Interface:      "eno1.20",
			ReservedIP:     "192.168.20.92",
			Enabled:        false,
			Features:       []string{"roku"},
			SourceNetworks: []string{"br0"},
		},
		{
			// WAN or missing source network must never be opened.
			MAC:            "aa:bb:cc:00:00:03",
			Interface:      "eno1.20",
			ReservedIP:     "192.168.20.93",
			Enabled:        true,
			Features:       []string{"roku"},
			SourceNetworks: []string{"eth0", "missing0"},
		},
		{
			// Device whose interface is no longer isolated must emit zero rules.
			MAC:            "aa:bb:cc:00:00:04",
			Interface:      "eno1.99",
			ReservedIP:     "192.168.99.50",
			Enabled:        true,
			Features:       []string{"roku"},
			SourceNetworks: []string{"br0"},
		},
	}
	sourceCIDRs := map[string]string{
		"br0":  "192.168.1.0/24",
		"eth0": "203.0.113.0/24",
	}

	rs, err := fm.generateFullRulesetWithDevices(
		[]string{"eth0"}, []string{"br0"}, []string{"eno1.20"}, nil,
		devices, sourceCIDRs, testCfg(nil), nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	wantForward := `iifname "br0" oifname "eno1.20" ip saddr 192.168.1.0/24 ip daddr 192.168.20.91 tcp dport 8060 counter accept`
	if !strings.Contains(rs, wantForward) {
		t.Errorf("ruleset missing Roku forward rule %q\n%s", wantForward, rs)
	}
	wantWoL := `iifname "br0" oifname "eno1.20" ip saddr 192.168.1.0/24 ip daddr 192.168.20.91 udp dport { 7, 9 } counter accept`
	if !strings.Contains(rs, wantWoL) {
		t.Errorf("ruleset missing Roku WoL forward rule %q\n%s", wantWoL, rs)
	}
	wantWoLRedirect := `iifname "br0" ip saddr 192.168.1.0/24 ip daddr 192.168.20.91 udp dport { 7, 9 } counter redirect`
	if !strings.Contains(rs, wantWoLRedirect) {
		t.Errorf("ruleset missing Roku WoL prerouting redirect rule %q\n%s", wantWoLRedirect, rs)
	}
	wantInput := `iifname "eno1.20" ip saddr 192.168.20.91 udp sport 1900 counter accept`
	if !strings.Contains(rs, wantInput) {
		t.Errorf("ruleset missing Roku discovery input rule %q\n%s", wantInput, rs)
	}
	wantPL := `iifname "eno1.20" oifname "br0" ip saddr 192.168.20.91 ip daddr 192.168.1.0/24 udp sport 1024-65535 udp dport 1024-65535 counter accept`
	if !strings.Contains(rs, wantPL) {
		t.Errorf("ruleset missing unified Roku private listening rule %q\n%s", wantPL, rs)
	}
	for _, forbidden := range []string{"192.168.20.92", "192.168.20.93", "192.168.99.50", "203.0.113.0/24"} {
		if strings.Contains(rs, forbidden) {
			t.Errorf("ruleset must not contain forbidden/disabled device rule for %s:\n%s", forbidden, rs)
		}
	}
	if err := validateNftablesConf(rs); err != nil {
		t.Errorf("helper would reject generated ruleset: %v", err)
	}

	// Legacy ["roku", "roku_private_listening"] must deduplicate cleanly (no duplicate nft rules).
	devices[0].Features = []string{"roku", "roku_private_listening"}
	rsPL, err := fm.generateFullRulesetWithDevices(
		[]string{"eth0"}, []string{"br0"}, []string{"eno1.20"}, nil,
		devices[:1], sourceCIDRs, testCfg(nil), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(rsPL, wantPL) != 1 {
		t.Errorf("expected exactly 1 private listening rule, got %d:\n%s", strings.Count(rsPL, wantPL), rsPL)
	}
	if err := validateNftablesConf(rsPL); err != nil {
		t.Errorf("helper would reject legacy private listening ruleset: %v", err)
	}

	// Google Cast preset generates scoped mDNS input + Cast TCP/UDP forward rules.
	devices[0].Features = []string{"google_cast"}
	rsCast, err := fm.generateFullRulesetWithDevices(
		[]string{"eth0"}, []string{"br0"}, []string{"eno1.20"}, nil,
		devices[:1], sourceCIDRs, testCfg(nil), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`iifname "eno1.20" ip saddr 192.168.20.91 udp sport 5353 counter accept`,
		`iifname "br0" oifname "eno1.20" ip saddr 192.168.1.0/24 ip daddr 192.168.20.91 tcp dport { 8008, 8009, 8443 } counter accept`,
		`iifname "br0" oifname "eno1.20" ip saddr 192.168.1.0/24 ip daddr 192.168.20.91 udp dport 32768-61000 counter accept`,
	} {
		if !strings.Contains(rsCast, want) {
			t.Errorf("Google Cast ruleset missing %q:\n%s", want, rsCast)
		}
	}
	if err := validateNftablesConf(rsCast); err != nil {
		t.Errorf("helper would reject Google Cast ruleset: %v", err)
	}
}

func TestSafeDeviceAccessCommentSanitizes(t *testing.T) {
	got := safeDeviceAccessComment(`Living "TV"; $(id)\n{}`, "aa:bb:cc:00:00:01")
	if strings.ContainsAny(got, "\"\\;${}\n\r") {
		t.Fatalf("unsafe characters survived sanitization: %q", got)
	}
}

func TestDiscoveryUnitHardening(t *testing.T) {
	unit, err := os.ReadFile("../softrouter-discovery.service")
	if err != nil {
		t.Fatal(err)
	}
	text := string(unit)
	for _, want := range []string{
		"User=softrouter",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ReadOnlyPaths=-/etc/softrouter",
		"InaccessiblePaths=-/run/softrouter-priv",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"MemoryDenyWriteExecute=yes",
		"AF_INET6",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("softrouter-discovery.service missing %s", want)
		}
	}
	var familyLine string
	for _, line := range strings.Split(text, "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "RestrictAddressFamilies=") {
			familyLine = trimmed
		}
	}
	families := make(map[string]bool)
	for _, f := range strings.Fields(strings.TrimPrefix(familyLine, "RestrictAddressFamilies=")) {
		families[f] = true
	}
	for _, req := range []string{"AF_INET", "AF_INET6", "AF_UNIX", "AF_NETLINK"} {
		if !families[req] {
			t.Errorf("softrouter-discovery.service RestrictAddressFamilies (%q) missing %s", familyLine, req)
		}
	}
}

func TestDeviceAccessCustomRulesControllerFilterAndMatterIPv6(t *testing.T) {
	fm := &FirewallManager{}
	devices := []AccessDevice{
		{
			MAC:              "aa:bb:cc:00:00:55",
			Interface:        "eno1.20",
			ReservedIP:       "192.168.20.55",
			ReservedIPv6:     "fd00:20::55",
			Enabled:          true,
			Features:         []string{"matter", "tuya_local"},
			SourceNetworks:   []string{"br0"},
			AllowedSourceIPs: []string{"192.168.1.50"},
			CustomRules: []CustomPortRule{
				{Direction: "source_to_device", Proto: "tcp", Port: 9100},
				{Direction: "device_to_source", Proto: "udp", Port: 9200, PortEnd: 9205},
			},
		},
	}
	rs, err := fm.generateFullRulesetWithDevicesV6(
		[]string{"eth0"}, []string{"br0"}, []string{"eno1.20"}, nil,
		devices,
		map[string]string{"br0": "192.168.1.0/24"},
		map[string]string{"br0": "fd00:1::/64"},
		map[string]string{"eno1.20": "fd00:20::/64"},
		testCfg(nil), nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		// Controller IP filter narrows source IPv4 to 192.168.1.50 instead of 192.168.1.0/24.
		`iifname "br0" oifname "eno1.20" ip saddr 192.168.1.50 ip daddr 192.168.20.55 tcp dport 6668 counter accept`,
		`iifname "br0" oifname "eno1.20" ip saddr 192.168.1.50 ip daddr 192.168.20.55 tcp dport 9100 counter accept`,
		`iifname "eno1.20" oifname "br0" ip saddr 192.168.20.55 ip daddr 192.168.1.50 udp dport 9200-9205 counter accept`,
		// Matter IPv4 + IPv6 rules + IPv6 mDNS input rules.
		`iifname "eno1.20" ip6 saddr fd00:20::55 udp sport 5353 counter accept`,
		`iifname "br0" oifname "eno1.20" ip6 saddr fd00:1::/64 ip6 daddr fd00:20::55 tcp dport 5540 counter accept`,
		`iifname "eno1.20" oifname "br0" ip6 saddr fd00:20::55 ip6 daddr fd00:1::/64 udp dport 5540 counter accept`,
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset missing %q:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, `ip saddr 192.168.1.0/24 ip daddr 192.168.20.55`) {
		t.Errorf("controller IP filter must replace subnet-wide saddr with 192.168.1.50:\n%s", rs)
	}
	if err := validateNftablesConf(rs); err != nil {
		t.Errorf("helper would reject ruleset: %v", err)
	}
}

func TestDeviceAccessLearnRulesPlacementAndScoping(t *testing.T) {
	dev := AccessDevice{
		MAC:            "f8:4f:ad:8e:3f:34",
		Interface:      "eno1.20",
		ReservedIP:     "192.168.20.24",
		Enabled:        true,
		Features:       []string{"roku"},
		SourceNetworks: []string{"eno1"},
	}
	sourceCIDRs := map[string]string{
		"eno1": "192.168.1.0/24",
		"br0":  "192.168.3.0/24",
	}
	sessions := []learnSessionSnapshot{{
		MAC:            dev.MAC,
		Interface:      dev.Interface,
		ReservedIP:     dev.ReservedIP,
		SourceNetworks: []string{"eno1", "br0"}, // br0 is not selected on the device so it must not emit
		Active:         true,
	}}

	var b strings.Builder
	writeDeviceAccessLearnRules(&b, []string{"eno1", "br0"}, []string{"eno1.20"}, sourceCIDRs, []AccessDevice{dev}, sessions)
	out := b.String()

	wantIn := `iifname "eno1" oifname "eno1.20" ip saddr 192.168.1.0/24 ip daddr 192.168.20.24 limit rate 60/minute burst 30 packets counter log prefix "[DA-LEARN] "`
	wantOut := `iifname "eno1.20" oifname "eno1" ip saddr 192.168.20.24 ip daddr 192.168.1.0/24 limit rate 60/minute burst 30 packets counter log prefix "[DA-LEARN] "`
	if !strings.Contains(out, wantIn) || !strings.Contains(out, wantOut) {
		t.Fatalf("missing expected learn rules:\n%s", out)
	}
	if strings.Contains(out, "br0") {
		t.Fatalf("learn rules must not include unselected source network br0:\n%s", out)
	}
	if strings.Contains(out, "accept") {
		t.Fatalf("learn rules must never accept traffic:\n%s", out)
	}

	// Verify end-to-end ruleset puts learn log before [FORWARD DROP].
	deviceLearnMu.Lock()
	deviceLearnSessions = map[string]*learnSession{}
	deviceLearnMu.Unlock()
	fm := &FirewallManager{}
	rs, err := fm.generateFullRulesetWithDevices(
		[]string{"eth0"}, []string{"eno1", "br0"}, []string{"eno1.20"}, nil,
		[]AccessDevice{dev}, sourceCIDRs, testCfg(nil), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rs, learnLogPrefix) {
		t.Fatalf("inactive learn must not emit %s rules", learnLogPrefix)
	}
	if err := validateNftablesConf(rs); err != nil {
		t.Errorf("helper validation failed: %v", err)
	}
}
