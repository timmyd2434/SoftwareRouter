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
	wantInput := `iifname "eno1.20" ip saddr 192.168.20.91 udp sport 1900 counter accept`
	if !strings.Contains(rs, wantInput) {
		t.Errorf("ruleset missing Roku discovery input rule %q\n%s", wantInput, rs)
	}
	for _, forbidden := range []string{"192.168.20.92", "192.168.20.93", "192.168.99.50", "203.0.113.0/24"} {
		if strings.Contains(rs, forbidden) {
			t.Errorf("ruleset must not contain forbidden/disabled device rule for %s:\n%s", forbidden, rs)
		}
	}
	if err := validateNftablesConf(rs); err != nil {
		t.Errorf("helper would reject generated ruleset: %v", err)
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
	} {
		if !strings.Contains(text, want) {
			t.Errorf("softrouter-discovery.service missing %s", want)
		}
	}
}
