package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	publicIPv4Endpoints = []string{"https://ifconfig.me/ip", "https://api.ipify.org"}
	vpnPublicIPClient   = newIPv4HTTPClient(6 * time.Second)
	detectPublicIPv4Fn  = fetchVPNPublicIPv4
)

func newIPv4HTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", addr)
			},
		},
	}
}

func fetchVPNPublicIPv4() (string, error) {
	// Force tcp4 dialing so dual-stack routers never return an IPv6 WAN address in auto mode.
	var lastErr error
	for _, endpointURL := range publicIPv4Endpoints {
		req, err := http.NewRequest(http.MethodGet, endpointURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "SoftRouter/1.0")
		resp, err := vpnPublicIPClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpointURL)
			continue
		}
		raw := strings.TrimSpace(string(body))
		parsed := net.ParseIP(raw)
		if parsed == nil || parsed.To4() == nil {
			lastErr = fmt.Errorf("expected IPv4 address from %s, got %q", endpointURL, raw)
			continue
		}
		return parsed.To4().String(), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no public IPv4 lookup endpoints configured")
	}
	return "", fmt.Errorf("auto-detection failed: %v", lastErr)
}

// getVPNEndpoint resolves the VPN endpoint based on configuration
// Supports: auto-detection (IPv4), static IP, or hostname/DDNS
func getVPNEndpoint() (string, error) {
	cfg := loadVPNConfig()

	switch cfg.VPNServer.EndpointType {
	case "hostname":
		ep := strings.TrimSpace(cfg.VPNServer.Endpoint)
		if ep == "" {
			return "", fmt.Errorf("hostname configured but empty - please set VPN endpoint in settings")
		}
		return ep, nil

	case "ip":
		ep := strings.TrimSpace(cfg.VPNServer.Endpoint)
		if ep == "" {
			return "", fmt.Errorf("static IP configured but empty - please set VPN endpoint in settings")
		}
		parsed := net.ParseIP(ep)
		if parsed == nil {
			return "", fmt.Errorf("invalid IP address: %s", ep)
		}
		return ep, nil

	case "auto":
		fallthrough
	default:
		return detectPublicIPv4Fn()
	}
}

// OpenVPNServerStatus structure
type OpenVPNServerStatus struct {
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	ClientCount int    `json:"client_count"`
}

// OpenVPNClientCert represents a generated client
type OpenVPNClientCert struct {
	Name      string `json:"name"`
	State     string `json:"state"` // V=Valid, R=Revoked
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

const (
	ovpnServerDir  = "/etc/openvpn/server"
	ovpnEasyRsaDir = "/etc/openvpn/easy-rsa"
	ovpnSystemd    = "openvpn-server@server"
	ovpnPort       = 1194
	ovpnSubnet     = "10.8.1.0 255.255.255.0"
)

// getOpenVPNServerStatus returns the health and install state
func getOpenVPNServerStatus(w http.ResponseWriter, r *http.Request) {
	status := OpenVPNServerStatus{
		Port:     ovpnPort,
		Protocol: "UDP",
	}

	// Check if configured
	if ok, _ := managedPathExists(filepath.Join(ovpnServerDir, "server.conf")); ok {
		status.Installed = true
	}

	// Check if running
	out, _ := runPrivilegedOutput("systemctl", "is-active", ovpnSystemd)
	if strings.TrimSpace(string(out)) == "active" {
		status.Running = true
	}

	// Count clients (using index.txt)
	clients, _ := listOpenVPNClientsInternal()
	status.ClientCount = len(clients)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// setupOpenVPNServer initializes PKI and configures the server
func setupOpenVPNServer(w http.ResponseWriter, r *http.Request) {
	// 1. Prepare Directory
	_ = removeManagedDirAll(ovpnEasyRsaDir)
	if err := runPrivileged("cp", "-r", "/usr/share/easy-rsa", ovpnEasyRsaDir); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "Failed to copy easy-rsa", err)
		return
	}

	// 2. PKI Initialization - run each command individually (no shell needed)
	// init-pki
	if out, err := runPrivilegedInDirCombinedOutput(ovpnEasyRsaDir, "./easyrsa", "init-pki"); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "PKI init failed", fmt.Errorf("%s", string(out)))
		return
	}

	// build-ca (pipe "SoftRouter-CA" as stdin for the CN prompt)
	if out, err := runPrivilegedWithStdinInDir(ovpnEasyRsaDir, []byte("SoftRouter-CA\n"), "./easyrsa", "build-ca", "nopass"); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "CA generation failed", fmt.Errorf("%s", string(out)))
		return
	}

	// build-server-full
	if out, err := runPrivilegedInDirCombinedOutput(ovpnEasyRsaDir, "./easyrsa", "build-server-full", "server", "nopass"); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "Server cert failed", fmt.Errorf("%s", string(out)))
		return
	}

	// gen-dh
	if out, err := runPrivilegedInDirCombinedOutput(ovpnEasyRsaDir, "./easyrsa", "gen-dh"); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "DH generation failed", fmt.Errorf("%s", string(out)))
		return
	}

	// Generate TLS key
	if err := runPrivilegedInDir(ovpnEasyRsaDir, "openvpn", "--genkey", "--secret", "ta.key"); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "TLS key generation failed", err)
		return
	}

	// Copy certs to server dir
	for _, f := range []string{"pki/ca.crt", "pki/private/server.key", "pki/issued/server.crt", "pki/dh.pem", "ta.key"} {
		src := filepath.Join(ovpnEasyRsaDir, f)
		if err := copyManagedPath(src, filepath.Join(ovpnServerDir, filepath.Base(src))); err != nil {
			respondSystemError(w, ErrVPNCreateFailed, "Failed to copy PKI file", err)
			return
		}
	}

	// 3. Write Server Config
	serverConf := fmt.Sprintf(`
port %d
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh dh.pem
auth SHA256
tls-crypt ta.key
topology subnet
server %s
ifconfig-pool-persist ipp.txt
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 1.0.0.1"
keepalive 10 120
cipher AES-256-GCM
user nobody
group nogroup
persist-key
persist-tun
status openvpn-status.log
verb 3
explicit-exit-notify 1
`, ovpnPort, ovpnSubnet)

	if err := writeRootConfig(filepath.Join(ovpnServerDir, "server.conf"), []byte(serverConf), 0600); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "Failed to write config", err)
		return
	}

	// 4. Enable IP Forwarding (if not already)
	// Managed by SoftRouter core usually, but ensure it

	// 5. Start Service
	runPrivileged("systemctl", "enable", ovpnSystemd)
	if err := runPrivileged("systemctl", "restart", ovpnSystemd); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "Failed to start service", err)
		return
	}

	// 6. Firewall: the listener rule now lives in the managed ruleset (generated
	// from the existence of server.conf). The old `nft add rule inet filter ...`
	// targeted a table that no longer exists, so it silently did nothing.
	if firewallManager != nil {
		if err := firewallManager.ApplyFirewallRules(true); err != nil {
			log.Printf("WARNING: failed to re-apply firewall after OpenVPN setup: %v", err)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success", "message": "OpenVPN Server configured and started"})
}

// listOpenVPNClients returns client list
func listOpenVPNClients(w http.ResponseWriter, r *http.Request) {
	clients, err := listOpenVPNClientsInternal()
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Failed to check OpenVPN status", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(clients)
}

func listOpenVPNClientsInternal() ([]OpenVPNClientCert, error) {
	indexFile := filepath.Join(ovpnEasyRsaDir, "pki", "index.txt")
	// #nosec G304 G703: path is validated or constructed from safe internal sources
	data, err := readManagedFile(indexFile)
	if err != nil {
		if os.IsNotExist(err) {
			return []OpenVPNClientCert{}, nil
		}
		return nil, err
	}

	var clients []OpenVPNClientCert
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 5 {
			continue
		}

		// Format: V <expiry> <revocation> <serial> <file> <subject>
		// Subject usually: /CN=clientname
		state := parts[0]
		if state != "V" {
			continue
		} // Only show valid for now

		subject := parts[5] // /CN=myclient
		name := strings.TrimPrefix(subject, "/CN=")

		// Parse dates if needed (YYMMDDHHMMSSZ)

		clients = append(clients, OpenVPNClientCert{
			Name:      name,
			State:     state,
			ExpiresAt: parts[1],
		})
	}
	return clients, nil
}

// createOpenVPNClient generates a new client cert and .ovpn file
func createOpenVPNClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.Name == "" || !validVPNClientName.MatchString(req.Name) {
		http.Error(w, "Invalid name: must be alphanumeric, hyphens, or underscores only", http.StatusBadRequest)
		return
	}

	// Generate Cert using easyrsa in its working directory
	if out, err := runPrivilegedInDirCombinedOutput(ovpnEasyRsaDir, "./easyrsa", "build-client-full", req.Name, "nopass"); err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "Failed to generate cert", fmt.Errorf("%s", string(out)))
		return
	}

	// Build .ovpn content
	ca, _ := readManagedFile(filepath.Join(ovpnServerDir, "ca.crt"))
	ta, _ := readManagedFile(filepath.Join(ovpnServerDir, "ta.key"))
	cert, _ := readManagedFile(filepath.Join(ovpnEasyRsaDir, "pki", "issued", req.Name+".crt"))
	key, _ := readManagedFile(filepath.Join(ovpnEasyRsaDir, "pki", "private", req.Name+".key"))

	// Get VPN endpoint from configuration
	publicIP, err := getVPNEndpoint()
	if err != nil {
		respondSystemError(w, ErrVPNCreateFailed, "Failed to determine VPN endpoint", err)
		return
	}

	ovpnConfig := fmt.Sprintf(`client
dev tun
proto udp
remote %s %d
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
auth SHA256
cipher AES-256-GCM
verb 3
<ca>
%s
</ca>
<cert>
%s
</cert>
<key>
%s
</key>
<tls-crypt>
%s
</tls-crypt>
`, publicIP, ovpnPort, string(ca), string(cert), string(key), string(ta))

	// Store temporarily or just return?
	// The requirement implies we want to download it later.
	// Let's store it in a safe place.
	clientConfDir := "/var/www/softrouter/vpn_configs"
	os.MkdirAll(clientConfDir, 0700) // Restricted
	// #nosec G304 G703: path is validated or constructed from safe internal sources
	os.WriteFile(filepath.Join(clientConfDir, req.Name+".ovpn"), []byte(ovpnConfig), 0600)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":      "success",
		"config_path": req.Name + ".ovpn",
	})
}

// downloadOpenVPNClient returns the file
func downloadOpenVPNClient(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" || !validVPNClientName.MatchString(name) {
		http.Error(w, "Invalid name", http.StatusBadRequest)
		return
	}
	path := filepath.Join("/var/www/softrouter/vpn_configs", name+".ovpn")

	// #nosec G304 G703: path is validated or constructed from safe internal sources
	if _, err := os.Stat(path); os.IsNotExist(err) {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.ovpn\"", name))
	http.ServeFile(w, r, path)
}

// deleteOpenVPNClient revokes the cert
func deleteOpenVPNClient(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" || !validVPNClientName.MatchString(name) {
		http.Error(w, "Invalid name", http.StatusBadRequest)
		return
	}

	// Revoke
	runPrivilegedInDirCombinedOutput(ovpnEasyRsaDir, "./easyrsa", "--batch", "revoke", name)

	// Gen CRL
	runPrivilegedInDirCombinedOutput(ovpnEasyRsaDir, "./easyrsa", "gen-crl")

	// Copy CRL to server dir
	_ = copyManagedPath(filepath.Join(ovpnEasyRsaDir, "pki", "crl.pem"), filepath.Join(ovpnServerDir, "crl.pem"))

	// Remove .ovpn
	// #nosec G304 G703: path is validated or constructed from safe internal sources
	os.Remove(filepath.Join("/var/www/softrouter/vpn_configs", name+".ovpn"))

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "revoked"})
}
