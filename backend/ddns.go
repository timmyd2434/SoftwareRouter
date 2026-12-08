package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// DDNSConfig stores Dynamic DNS configuration and runtime sync status.
type DDNSConfig struct {
	Enabled         bool   `json:"enabled"`
	Provider        string `json:"provider"`          // "cloudflare"
	APIToken        string `json:"api_token"`         // Cloudflare API Token (Zone:DNS:Edit)
	ZoneID          string `json:"zone_id"`           // Optional; auto-resolved from record_name if empty
	RecordName      string `json:"record_name"`       // FQDN, e.g. vpn.example.com
	Proxied         bool   `json:"proxied"`           // Must be false for UDP VPNs
	TTL             int    `json:"ttl"`               // 1 = Auto, or 60..86400
	IntervalMinutes int    `json:"interval_minutes"`  // Sync interval in minutes (default 5)
	SyncVPNEndpoint bool   `json:"sync_vpn_endpoint"` // Set vpn_server.endpoint to record_name
	LastIP          string `json:"last_ip"`
	LastUpdated     string `json:"last_updated"`
	LastStatus      string `json:"last_status"`
	LastError       string `json:"last_error"`
}

var (
	ddnsConfigPath = "/etc/softrouter/ddns.json"
	ddnsMu         sync.Mutex
	ddnsHTTPClient = &http.Client{Timeout: 15 * time.Second}
	ddnsAPIBase    = "https://api.cloudflare.com/client/v4"
	ddnsIPCheckURL = "https://api.ipify.org"
)

func loadDDNSConfig() DDNSConfig {
	ddnsMu.Lock()
	defer ddnsMu.Unlock()
	return loadDDNSConfigLocked()
}

func loadDDNSConfigLocked() DDNSConfig {
	cfg := DDNSConfig{
		Provider:        "cloudflare",
		TTL:             1,
		IntervalMinutes: 5,
	}
	data, err := os.ReadFile(ddnsConfigPath)
	if err != nil {
		return cfg
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Printf("[DDNS] Failed to parse %s: %v", ddnsConfigPath, err)
	}
	if cfg.Provider == "" {
		cfg.Provider = "cloudflare"
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 1
	}
	if cfg.IntervalMinutes <= 0 {
		cfg.IntervalMinutes = 5
	}
	return cfg
}

func saveDDNSConfigLocked(cfg DDNSConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ddnsConfigPath, data, 0600)
}

func fetchPublicIPv4() (string, error) {
	resp, err := ddnsHTTPClient.Get(ddnsIPCheckURL)
	if err != nil {
		return "", fmt.Errorf("public IP lookup failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("public IP lookup returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", err
	}
	ipStr := strings.TrimSpace(string(body))
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("invalid public IPv4 address %q", ipStr)
	}
	return ip.To4().String(), nil
}

type cfAPIResponse struct {
	Success bool            `json:"success"`
	Errors  []cfAPIError    `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func sanitizeCFToken(raw string) string {
	t := strings.TrimSpace(raw)
	if len(t) > 7 && strings.EqualFold(t[:7], "bearer ") {
		t = strings.TrimSpace(t[7:])
	}
	return t
}

func cfRequest(method, path, token string, payload interface{}) (json.RawMessage, error) {
	token = sanitizeCFToken(token)
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ddnsAPIBase+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := ddnsHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var parsed cfAPIResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("cloudflare API invalid JSON (HTTP %d): %w", resp.StatusCode, err)
	}
	if !parsed.Success {
		if len(parsed.Errors) > 0 {
			if parsed.Errors[0].Code == 9109 {
				return nil, fmt.Errorf("cloudflare error 9109: Invalid access token (ensure you pasted a Cloudflare API Token with Zone:DNS:Edit permission, not a Global API Key)")
			}
			return nil, fmt.Errorf("cloudflare error %d: %s", parsed.Errors[0].Code, parsed.Errors[0].Message)
		}
		return nil, fmt.Errorf("cloudflare API request failed (HTTP %d)", resp.StatusCode)
	}
	return parsed.Result, nil
}

func resolveCloudflareZoneID(token, recordName string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(recordName, "."), ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("invalid FQDN %q", recordName)
	}
	// Walk from most-specific zone candidate up to apex (e.g. a.b.example.com -> b.example.com -> example.com)
	for i := 0; i <= len(labels)-2; i++ {
		candidate := strings.Join(labels[i:], ".")
		res, err := cfRequest(http.MethodGet, "/zones?name="+url.QueryEscape(candidate), token, nil)
		if err != nil {
			return "", err
		}
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(res, &zones); err == nil && len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("no matching Cloudflare zone found for %q", recordName)
}

// syncDDNSNow checks the current public IPv4 and updates Cloudflare if needed.
func syncDDNSNow(force bool) (DDNSConfig, error) {
	ddnsMu.Lock()
	cfg := loadDDNSConfigLocked()
	ddnsMu.Unlock()

	if !cfg.Enabled && !force {
		return cfg, nil
	}
	if cfg.APIToken == "" || cfg.RecordName == "" {
		return cfg, fmt.Errorf("Cloudflare API token and record name are required")
	}

	currentIP, err := fetchPublicIPv4()
	if err != nil {
		ddnsMu.Lock()
		cfg.LastStatus = "error"
		cfg.LastError = err.Error()
		_ = saveDDNSConfigLocked(cfg)
		ddnsMu.Unlock()
		return cfg, err
	}

	if !force && cfg.LastIP == currentIP && cfg.LastStatus == "ok" {
		return cfg, nil
	}

	zoneID := strings.TrimSpace(cfg.ZoneID)
	if zoneID == "" {
		zoneID, err = resolveCloudflareZoneID(cfg.APIToken, cfg.RecordName)
		if err != nil {
			ddnsMu.Lock()
			cfg.LastStatus = "error"
			cfg.LastError = err.Error()
			_ = saveDDNSConfigLocked(cfg)
			ddnsMu.Unlock()
			return cfg, err
		}
	}

	listPath := fmt.Sprintf("/zones/%s/dns_records?type=A&name=%s", url.PathEscape(zoneID), url.QueryEscape(cfg.RecordName))
	res, err := cfRequest(http.MethodGet, listPath, cfg.APIToken, nil)
	if err != nil {
		ddnsMu.Lock()
		cfg.LastStatus = "error"
		cfg.LastError = err.Error()
		_ = saveDDNSConfigLocked(cfg)
		ddnsMu.Unlock()
		return cfg, err
	}

	var records []struct {
		ID      string `json:"id"`
		Content string `json:"content"`
		Proxied bool   `json:"proxied"`
		TTL     int    `json:"ttl"`
	}
	if err := json.Unmarshal(res, &records); err != nil {
		return cfg, err
	}

	recordPayload := map[string]interface{}{
		"type":    "A",
		"name":    cfg.RecordName,
		"content": currentIP,
		"ttl":     cfg.TTL,
		"proxied": cfg.Proxied,
	}

	if len(records) == 0 {
		_, err = cfRequest(http.MethodPost, fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID)), cfg.APIToken, recordPayload)
	} else if records[0].Content != currentIP || records[0].Proxied != cfg.Proxied || records[0].TTL != cfg.TTL || force {
		_, err = cfRequest(http.MethodPut, fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(records[0].ID)), cfg.APIToken, recordPayload)
	}

	ddnsMu.Lock()
	defer ddnsMu.Unlock()
	cfg.ZoneID = zoneID
	if err != nil {
		cfg.LastStatus = "error"
		cfg.LastError = err.Error()
		_ = saveDDNSConfigLocked(cfg)
		return cfg, err
	}

	cfg.LastIP = currentIP
	cfg.LastUpdated = time.Now().UTC().Format(time.RFC3339)
	cfg.LastStatus = "ok"
	cfg.LastError = ""
	_ = saveDDNSConfigLocked(cfg)
	return cfg, nil
}

func initDDNS() {
	go func() {
		// Initial check shortly after startup
		time.Sleep(10 * time.Second)
		for {
			cfg := loadDDNSConfig()
			if cfg.Enabled {
				if _, err := syncDDNSNow(false); err != nil {
					log.Printf("[DDNS] Sync failed: %v", err)
				}
			}
			interval := time.Duration(cfg.IntervalMinutes) * time.Minute
			if interval < time.Minute {
				interval = 5 * time.Minute
			}
			time.Sleep(interval)
		}
	}()
}

func maskDDNSConfig(cfg DDNSConfig) DDNSConfig {
	if cfg.APIToken != "" {
		cfg.APIToken = "********"
	}
	return cfg
}

func getDDNSConfigHandler(w http.ResponseWriter, r *http.Request) {
	cfg := loadDDNSConfig()
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, maskDDNSConfig(cfg))
}

func updateDDNSConfigHandler(w http.ResponseWriter, r *http.Request) {
	var req DDNSConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		respondInvalidRequest(w, "Invalid DDNS configuration payload")
		return
	}

	req.RecordName = strings.TrimSpace(req.RecordName)
	req.ZoneID = strings.TrimSpace(req.ZoneID)
	req.APIToken = sanitizeCFToken(req.APIToken)
	if req.Provider == "" {
		req.Provider = "cloudflare"
	}
	if req.Provider != "cloudflare" {
		respondInvalidRequest(w, "Unsupported DDNS provider")
		return
	}
	if req.IntervalMinutes < 1 {
		req.IntervalMinutes = 5
	}
	if req.TTL <= 0 {
		req.TTL = 1
	}

	ddnsMu.Lock()
	existing := loadDDNSConfigLocked()
	if req.APIToken == "" || req.APIToken == "********" {
		req.APIToken = existing.APIToken
	}
	// Preserve runtime status
	req.LastIP = existing.LastIP
	req.LastUpdated = existing.LastUpdated
	req.LastStatus = existing.LastStatus
	req.LastError = existing.LastError

	if err := saveDDNSConfigLocked(req); err != nil {
		ddnsMu.Unlock()
		respondSystemError(w, ErrSystemConfigSave, "Failed to save DDNS config", err)
		return
	}
	ddnsMu.Unlock()

	if req.SyncVPNEndpoint && req.RecordName != "" {
		mainCfg := loadConfig()
		mainCfg.VPNServer.EndpointType = "hostname"
		mainCfg.VPNServer.Endpoint = req.RecordName
		if err := saveConfig(mainCfg); err != nil {
			log.Printf("[DDNS] Failed to sync VPN endpoint: %v", err)
		}
	}

	logAuditEvent(getUsernameFromToken(r), "ddns.update", req.RecordName,
		fmt.Sprintf("{\"enabled\":%v,\"proxied\":%v}", req.Enabled, req.Proxied), getClientIP(r), true)

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, maskDDNSConfig(req))
}

func syncDDNSHandler(w http.ResponseWriter, r *http.Request) {
	cfg, err := syncDDNSNow(true)
	logAuditEvent(getUsernameFromToken(r), "ddns.sync", cfg.RecordName,
		fmt.Sprintf("{\"ip\":\"%s\",\"ok\":%v}", cfg.LastIP, err == nil), getClientIP(r), err == nil)
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, err.Error(), err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, maskDDNSConfig(cfg))
}

func verifyDDNSTokenHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		APIToken  string `json:"api_token"`
		AccountID string `json:"account_id"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)

	token := sanitizeCFToken(req.APIToken)
	if token == "" || token == "********" {
		token = sanitizeCFToken(loadDDNSConfig().APIToken)
	}
	if token == "" {
		respondInvalidRequest(w, "API token is required")
		return
	}

	res, err := cfRequest(http.MethodGet, "/user/tokens/verify", token, nil)
	if err != nil && strings.TrimSpace(req.AccountID) != "" {
		res, err = cfRequest(http.MethodGet, fmt.Sprintf("/accounts/%s/tokens/verify", url.PathEscape(strings.TrimSpace(req.AccountID))), token, nil)
	}
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, err.Error(), err)
		return
	}

	var result struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(res, &result)
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, map[string]interface{}{
		"valid":  true,
		"status": result.Status,
	})
}
