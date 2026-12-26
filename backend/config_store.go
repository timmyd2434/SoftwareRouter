package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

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



