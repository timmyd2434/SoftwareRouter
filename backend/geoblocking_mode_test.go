package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestGeoBlockingDualListValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     GeoBlockingConfig
		wantErr bool
	}{
		{
			name: "valid blocklist",
			cfg: GeoBlockingConfig{
				Enabled:          true,
				BlockedCountries: []string{"CN", "RU"},
				AllowedCountries: []string{},
				AllowPrivateIPs:  true,
				Mode:             "blocklist",
			},
		},
		{
			name: "valid allowlist when enabled with countries",
			cfg: GeoBlockingConfig{
				Enabled:          true,
				BlockedCountries: []string{"CN"},
				AllowedCountries: []string{"US", "CA"},
				AllowPrivateIPs:  true,
				Mode:             "allowlist",
			},
		},
		{
			name: "empty allowlist allowed while disabled",
			cfg: GeoBlockingConfig{
				Enabled:          false,
				BlockedCountries: []string{"CN"},
				AllowedCountries: []string{},
				AllowPrivateIPs:  true,
				Mode:             "allowlist",
			},
		},
		{
			name: "empty allowlist rejected when enabled",
			cfg: GeoBlockingConfig{
				Enabled:          true,
				BlockedCountries: []string{"CN"},
				AllowedCountries: []string{},
				AllowPrivateIPs:  true,
				Mode:             "allowlist",
			},
			wantErr: true,
		},
		{
			name: "invalid mode",
			cfg: GeoBlockingConfig{
				Mode: "whitelist",
			},
			wantErr: true,
		},
		{
			name: "invalid lowercase in allowedCountries",
			cfg: GeoBlockingConfig{
				Enabled:          true,
				AllowedCountries: []string{"us"},
				Mode:             "allowlist",
			},
			wantErr: true,
		},
		{
			name: "invalid non-alpha in allowedCountries",
			cfg: GeoBlockingConfig{
				Enabled:          true,
				AllowedCountries: []string{"U1"},
				Mode:             "allowlist",
			},
			wantErr: true,
		},
		{
			name: "invalid length in blockedCountries",
			cfg: GeoBlockingConfig{
				Enabled:          true,
				BlockedCountries: []string{"USA"},
				Mode:             "blocklist",
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateGeoBlockingConfig(&tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestGeoBlockingLegacyJSONCompatibility(t *testing.T) {
	origCfgPath := geoBlockingConfigPath
	origIPDir := countryIPListsDir
	defer func() {
		geoBlockingConfigPath = origCfgPath
		countryIPListsDir = origIPDir
	}()

	tmpDir := t.TempDir()
	geoBlockingConfigPath = filepath.Join(tmpDir, "geoblocking.json")
	countryIPListsDir = filepath.Join(tmpDir, "country-ip-lists")

	// Legacy config missing allowedCountries and with empty mode
	legacy := `{"enabled":true,"blockedCountries":["cn","CN","ru"],"allowPrivateIPs":true,"mode":""}`
	if err := os.WriteFile(geoBlockingConfigPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadGeoBlockingConfig()
	if err != nil {
		t.Fatalf("loadGeoBlockingConfig failed: %v", err)
	}
	if cfg.Mode != "blocklist" {
		t.Errorf("expected default mode 'blocklist', got %q", cfg.Mode)
	}
	if cfg.AllowedCountries == nil || len(cfg.AllowedCountries) != 0 {
		t.Errorf("expected empty non-nil AllowedCountries slice, got %#v", cfg.AllowedCountries)
	}
	if len(cfg.BlockedCountries) != 2 || cfg.BlockedCountries[0] != "CN" || cfg.BlockedCountries[1] != "RU" {
		t.Errorf("expected deduplicated uppercase BlockedCountries [CN RU], got %#v", cfg.BlockedCountries)
	}

	// GET handler should serialize both arrays cleanly
	req := httptest.NewRequest(http.MethodGet, "/api/geoblocking/config", nil)
	rec := httptest.NewRecorder()
	handleGetGeoBlockingConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"allowedCountries":[]`) {
		t.Errorf("expected allowedCountries empty array in JSON response, got: %s", rec.Body.String())
	}
	var got GeoBlockingConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("failed to unmarshal GET response: %v", err)
	}
	if len(got.BlockedCountries) != 2 || got.Mode != "blocklist" {
		t.Errorf("unexpected decoded GET config: %+v", got)
	}

	// POST empty enabled allowlist should return 400 Bad Request before firewall invocation
	badBody := `{"enabled":true,"blockedCountries":["CN"],"allowedCountries":[],"allowPrivateIPs":true,"mode":"allowlist"}`
	postReq := httptest.NewRequest(http.MethodPost, "/api/geoblocking/config", bytes.NewBufferString(badBody))
	postRec := httptest.NewRecorder()
	handleUpdateGeoBlockingConfig(postRec, postReq)
	if postRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for empty enabled allowlist, got %d: %s", postRec.Code, postRec.Body.String())
	}
}

func TestGeoBlockingDualListSelectionAndChainRules(t *testing.T) {
	origIPDir := countryIPListsDir
	defer func() { countryIPListsDir = origIPDir }()

	countryIPListsDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(countryIPListsDir, "CN.txt"), []byte("1.0.1.0/24\n1.0.2.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(countryIPListsDir, "US.txt"), []byte("8.8.8.0/24\n198.51.100.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Blocklist mode uses BlockedCountries and ignores AllowedCountries
	blockCfg := &GeoBlockingConfig{
		Enabled:          true,
		BlockedCountries: []string{"CN"},
		AllowedCountries: []string{"US"},
		AllowPrivateIPs:  true,
		Mode:             "blocklist",
	}
	defs, err := generateGeoBlockingDefines(blockCfg)
	if err != nil {
		t.Fatalf("blocklist defines failed: %v", err)
	}
	if !strings.Contains(defs, "define GEOBLOCK_CN_1 = { 1.0.1.0/24, 1.0.2.0/24 }") {
		t.Errorf("expected CN define in blocklist mode, got:\n%s", defs)
	}
	if strings.Contains(defs, "GEOBLOCK_US_1") {
		t.Errorf("unexpected US define in blocklist mode:\n%s", defs)
	}
	rules := generateGeoBlockingRules(blockCfg)
	if !strings.Contains(rules, `ip saddr $GEOBLOCK_CN_1 drop comment "Block CN"`) {
		t.Errorf("expected Block CN drop rule, got:\n%s", rules)
	}
	if strings.Contains(rules, "Block all except allowlist") {
		t.Errorf("unexpected catch-all drop in blocklist mode:\n%s", rules)
	}
	if strings.Contains(rules, " accept ") {
		t.Errorf("geoblock chain rules must use return instead of accept:\n%s", rules)
	}

	// Allowlist mode uses AllowedCountries and ignores BlockedCountries
	allowCfg := &GeoBlockingConfig{
		Enabled:          true,
		BlockedCountries: []string{"CN"},
		AllowedCountries: []string{"US"},
		AllowPrivateIPs:  true,
		Mode:             "allowlist",
	}
	allowDefs, err := generateGeoBlockingDefines(allowCfg)
	if err != nil {
		t.Fatalf("allowlist defines failed: %v", err)
	}
	if !strings.Contains(allowDefs, "define GEOBLOCK_US_1 = { 8.8.8.0/24, 198.51.100.0/24 }") {
		t.Errorf("expected US define in allowlist mode, got:\n%s", allowDefs)
	}
	if strings.Contains(allowDefs, "GEOBLOCK_CN_1") {
		t.Errorf("unexpected CN define in allowlist mode:\n%s", allowDefs)
	}
	allowChain := generateGeoBlockingChain(allowCfg)
	for _, want := range []string{
		"chain geoblock {",
		`meta nfproto != ipv4 return comment "GeoBlocking skip non-IPv4"`,
		`ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return comment "Allow private IPs"`,
		`udp sport 67 udp dport 68 return comment "GeoBlocking allow DHCP"`,
		`ip saddr $GEOBLOCK_US_1 return comment "Allow US"`,
		`drop comment "Block all except allowlist"`,
	} {
		if !strings.Contains(allowChain, want) {
			t.Errorf("allowlist chain missing %q:\n%s", want, allowChain)
		}
	}
	if strings.Contains(allowChain, " accept ") {
		t.Errorf("allowlist geoblock chain must never emit accept (would bypass Guest/WAN firewall):\n%s", allowChain)
	}

	// Allowlist with missing zone file must not emit a bare catch-all drop rule
	missingAllowCfg := &GeoBlockingConfig{
		Enabled:          true,
		AllowedCountries: []string{"ZZ"},
		Mode:             "allowlist",
	}
	if got := generateGeoBlockingRules(missingAllowCfg); got != "" {
		t.Errorf("expected empty rules when allowlist zone files are missing, got:\n%s", got)
	}
}

func TestGeoBlockingFullRulesetBlocklistAndAllowlist(t *testing.T) {
	origCfgPath := geoBlockingConfigPath
	origIPDir := countryIPListsDir
	defer func() {
		geoBlockingConfigPath = origCfgPath
		countryIPListsDir = origIPDir
	}()

	tmpDir := t.TempDir()
	geoBlockingConfigPath = filepath.Join(tmpDir, "geoblocking.json")
	countryIPListsDir = filepath.Join(tmpDir, "country-ip-lists")
	if err := os.MkdirAll(countryIPListsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(countryIPListsDir, "CN.txt"), []byte("1.0.1.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(countryIPListsDir, "US.txt"), []byte("8.8.8.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}

	fm := &FirewallManager{}
	commentRe := regexp.MustCompile(`comment "([^"]+)"`)

	// 1. Allowlist mode with single WAN
	allowCfg := &GeoBlockingConfig{
		Enabled:          true,
		BlockedCountries: []string{"CN"},
		AllowedCountries: []string{"US"},
		AllowPrivateIPs:  true,
		Mode:             "allowlist",
	}
	if err := saveGeoBlockingConfig(allowCfg); err != nil {
		t.Fatal(err)
	}

	rsAllow, err := fm.generateFullRulesetGuest([]string{"eth0"}, []string{"br0"}, []string{"eth1.20"}, nil, testCfg(nil), nil)
	if err != nil {
		t.Fatalf("generateFullRulesetGuest allowlist failed: %v", err)
	}
	if err := validateNftablesConf(rsAllow); err != nil {
		t.Fatalf("validateNftablesConf rejected allowlist ruleset: %v", err)
	}

	// Ordering in chain input: ct state established,related accept MUST precede allowlist jump geoblock
	inputIdx := strings.Index(rsAllow, "  chain input {")
	forwardIdx := strings.Index(rsAllow, "  chain forward {")
	geoblockIdx := strings.Index(rsAllow, "  chain geoblock {")
	if inputIdx < 0 || forwardIdx <= inputIdx || geoblockIdx <= forwardIdx {
		t.Fatalf("unexpected chain layout in allowlist ruleset:\n%s", rsAllow)
	}
	inputSection := rsAllow[inputIdx:forwardIdx]
	estInput := strings.Index(inputSection, "ct state established,related accept")
	jumpInput := strings.Index(inputSection, `iifname "eth0" ct state new jump geoblock comment "GeoBlocking input"`)
	if estInput < 0 || jumpInput < 0 || estInput > jumpInput {
		t.Errorf("allowlist input jump must appear AFTER ct state established,related accept:\n%s", inputSection)
	}

	// Ordering in chain forward: established,related -> GeoBlocking forward -> Port forwarding DNAT accept
	forwardSection := rsAllow[forwardIdx:geoblockIdx]
	estFwd := strings.Index(forwardSection, "ct state established,related accept")
	jumpFwd := strings.Index(forwardSection, `iifname "eth0" ct state new jump geoblock comment "GeoBlocking forward"`)
	dnatFwd := strings.Index(forwardSection, `iifname "eth0" ct status dnat accept comment "Port forwarding"`)
	if estFwd < 0 || jumpFwd < 0 || dnatFwd < 0 || !(estFwd < jumpFwd && jumpFwd < dnatFwd) {
		t.Errorf("expected forward order established < jump geoblock < dnat accept:\n%s", forwardSection)
	}

	// Verify all GeoBlocking comments match geoRuleCommentPattern
	for _, line := range strings.Split(rsAllow, "\n") {
		if m := commentRe.FindStringSubmatch(line); len(m) == 2 {
			if strings.Contains(strings.ToLower(m[1]), "geoblock") ||
				strings.HasPrefix(m[1], "Allow ") ||
				strings.HasPrefix(m[1], "Block ") {
				if !geoRuleCommentPattern.MatchString(m[1]) {
					t.Errorf("comment %q does not match geoRuleCommentPattern", m[1])
				}
			}
		}
	}

	// Baseline firewall disabled -> geoblock omitted
	rsBase, err := fm.generateFullRuleset([]string{"eth0"}, []string{"br0"}, testCfg(func(c *Config) { c.FirewallEnabled = false }), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rsBase, "chain geoblock") || strings.Contains(rsBase, "GEOBLOCK_") {
		t.Errorf("baseline ruleset must not include geoblock rules:\n%s", rsBase)
	}

	// 2. Blocklist mode with multiple WAN interfaces
	blockCfg := &GeoBlockingConfig{
		Enabled:          true,
		BlockedCountries: []string{"CN"},
		AllowedCountries: []string{"US"},
		AllowPrivateIPs:  true,
		Mode:             "blocklist",
	}
	if err := saveGeoBlockingConfig(blockCfg); err != nil {
		t.Fatal(err)
	}
	rsBlock, err := fm.generateFullRuleset([]string{"eth0", "eth1"}, []string{"br0"}, testCfg(nil), nil)
	if err != nil {
		t.Fatalf("generateFullRuleset blocklist failed: %v", err)
	}
	if !strings.Contains(rsBlock, `iifname { "eth0", "eth1" } jump geoblock comment "GeoBlocking input"`) {
		t.Errorf("expected multi-WAN input jump in blocklist mode:\n%s", rsBlock)
	}
	if !strings.Contains(rsBlock, `iifname { "eth0", "eth1" } ct state new jump geoblock comment "GeoBlocking forward"`) {
		t.Errorf("expected multi-WAN forward jump in blocklist mode:\n%s", rsBlock)
	}
	blockInputIdx := strings.Index(rsBlock, `jump geoblock comment "GeoBlocking input"`)
	blockEstIdx := strings.Index(rsBlock, "ct state established,related accept")
	if blockInputIdx < 0 || blockEstIdx < 0 || blockInputIdx > blockEstIdx {
		t.Errorf("blocklist input jump should run BEFORE established,related accept:\n%s", rsBlock)
	}

	if os.Getuid() == 0 {
		if _, err := exec.LookPath("nft"); err == nil {
			for name, rs := range map[string]string{"allowlist": rsAllow, "blocklist": rsBlock} {
				f, _ := os.CreateTemp("", "geo-*.nft")
				_, _ = f.WriteString(rs)
				f.Close()
				out, err := exec.Command("nft", "-c", "-f", f.Name()).CombinedOutput()
				os.Remove(f.Name())
				if err != nil {
					t.Errorf("%s ruleset failed nft -c: %v\n%s\n---\n%s", name, err, out, rs)
				}
			}
		}
	}
}
