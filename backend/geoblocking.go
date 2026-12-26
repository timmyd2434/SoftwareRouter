package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// GeoBlockingConfig represents the geoblocking configuration
type GeoBlockingConfig struct {
	Enabled          bool     `json:"enabled"`          // Master switch
	BlockedCountries []string `json:"blockedCountries"` // Blacklist ISO codes: ["CN", "RU", "KP"]
	AllowedCountries []string `json:"allowedCountries"` // Whitelist ISO codes: ["US", "CA"]
	AllowPrivateIPs  bool     `json:"allowPrivateIPs"`  // Don't block RFC1918 addresses
	Mode             string   `json:"mode"`             // "blocklist" or "allowlist"
}

var (
	geoBlockingConfigPath = "/etc/softrouter/geoblocking.json"
	countryIPListsDir     = "/etc/softrouter/country-ip-lists"
)

// loadGeoBlockingConfig loads geoblocking configuration from disk
func loadGeoBlockingConfig() (*GeoBlockingConfig, error) {
	// Ensure directory exists
	dir := filepath.Dir(geoBlockingConfigPath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create config directory: %w", err)
	}

	// Check if file exists
	if _, err := os.Stat(geoBlockingConfigPath); os.IsNotExist(err) {
		// Return default config if file doesn't exist
		return &GeoBlockingConfig{
			Enabled:          false,
			BlockedCountries: []string{},
			AllowedCountries: []string{},
			AllowPrivateIPs:  true,
			Mode:             "blocklist",
		}, nil
	}

	data, err := os.ReadFile(geoBlockingConfigPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg GeoBlockingConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config JSON: %w", err)
	}

	normalizeGeoBlockingConfig(&cfg)
	return &cfg, nil
}

// saveGeoBlockingConfig saves geoblocking configuration to disk
func saveGeoBlockingConfig(cfg *GeoBlockingConfig) error {
	// Ensure directory exists
	dir := filepath.Dir(geoBlockingConfigPath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(geoBlockingConfigPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

func normalizeGeoCountryList(list []string) []string {
	if len(list) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, raw := range list {
		code := strings.ToUpper(strings.TrimSpace(raw))
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	return out
}

func normalizeGeoBlockingConfig(cfg *GeoBlockingConfig) {
	if cfg == nil {
		return
	}
	if cfg.Mode == "" {
		cfg.Mode = "blocklist"
	} else {
		cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	}
	cfg.BlockedCountries = normalizeGeoCountryList(cfg.BlockedCountries)
	cfg.AllowedCountries = normalizeGeoCountryList(cfg.AllowedCountries)
}

func activeGeoCountries(cfg *GeoBlockingConfig) []string {
	if cfg == nil {
		return nil
	}
	if cfg.Mode == "allowlist" {
		return cfg.AllowedCountries
	}
	return cfg.BlockedCountries
}

func validateGeoCountryList(name string, countries []string) error {
	for _, code := range countries {
		if code != strings.ToUpper(code) {
			return fmt.Errorf("invalid %s country code '%s': must be uppercase", name, code)
		}
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			return fmt.Errorf("invalid %s country code '%s': must be 2 uppercase letters", name, code)
		}
	}
	return nil
}

// validateGeoBlockingConfig validates the configuration
func validateGeoBlockingConfig(cfg *GeoBlockingConfig) error {
	if cfg.Mode != "blocklist" && cfg.Mode != "allowlist" {
		return fmt.Errorf("invalid mode: must be 'blocklist' or 'allowlist'")
	}

	if err := validateGeoCountryList("blocked", cfg.BlockedCountries); err != nil {
		return err
	}
	if err := validateGeoCountryList("allowed", cfg.AllowedCountries); err != nil {
		return err
	}

	if cfg.Enabled && cfg.Mode == "allowlist" && len(cfg.AllowedCountries) == 0 {
		return fmt.Errorf("allowlist mode requires at least one allowed country when enabled")
	}

	return nil
}

// getCountryIPListPath returns the path to a country's IP list file
func getCountryIPListPath(countryCode string) string {
	return filepath.Join(countryIPListsDir, fmt.Sprintf("%s.txt", strings.ToUpper(countryCode)))
}

// loadCountryIPList loads IP ranges for a country from disk
func loadCountryIPList(countryCode string) ([]string, error) {
	path := getCountryIPListPath(countryCode)

	// #nosec G304 G703: path is validated or constructed from safe internal sources
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read IP list for %s: %w", countryCode, err)
	}

	// Parse line by line
	lines := strings.Split(string(data), "\n")
	ipRanges := []string{}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ipRanges = append(ipRanges, line)
	}

	return ipRanges, nil
}

// downloadCountryIPList downloads IP ranges for a country from public source
func downloadCountryIPList(countryCode string) error {
	// Ensure directory exists
	if err := os.MkdirAll(countryIPListsDir, 0750); err != nil {
		return fmt.Errorf("failed to create IP lists directory: %w", err)
	}

	code := strings.ToUpper(countryCode)
	url := fmt.Sprintf("https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone", strings.ToLower(code))

	fmt.Printf("Downloading IP list for %s from %s\n", code, url)

	// Download using curl via privileged executor (allowlist-controlled)
	if err := runPrivileged("curl", "-f", "-s", "-L", "-o", getCountryIPListPath(code), url); err != nil {
		return fmt.Errorf("failed to download IP list for %s: %w", code, err)
	}

	fmt.Printf("Downloaded IP list for %s\n", code)
	return nil
}

// ensureCountryIPList ensures IP list for country exists, downloading if needed
func ensureCountryIPList(countryCode string) error {
	path := getCountryIPListPath(countryCode)

	// Check if file exists
	if _, err := os.Stat(path); err == nil {
		// File exists
		return nil
	}

	// Download it
	return downloadCountryIPList(countryCode)
}
