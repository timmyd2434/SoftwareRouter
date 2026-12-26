package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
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

