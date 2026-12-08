package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestCloudflareDDNSSyncAndMasking(t *testing.T) {
	tmpDir := t.TempDir()
	origPath := ddnsConfigPath
	origAPIBase := ddnsAPIBase
	origIPURL := ddnsIPCheckURL
	t.Cleanup(func() {
		ddnsConfigPath = origPath
		ddnsAPIBase = origAPIBase
		ddnsIPCheckURL = origIPURL
	})
	ddnsConfigPath = filepath.Join(tmpDir, "ddns.json")

	ipServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.55\n"))
	}))
	defer ipServer.Close()
	ddnsIPCheckURL = ipServer.URL

	updated := false
	cfServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-cf-token" {
			t.Fatalf("unexpected auth header: %s", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"zone123","name":"example.com"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone123/dns_records":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"rec456","content":"198.51.100.1","proxied":false,"ttl":1}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/zones/zone123/dns_records/rec456":
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["content"] != "203.0.113.55" {
				t.Fatalf("expected updated IP 203.0.113.55, got %v", body["content"])
			}
			updated = true
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec456"}}`))
		default:
			t.Fatalf("unexpected Cloudflare request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer cfServer.Close()
	ddnsAPIBase = cfServer.URL

	ddnsMu.Lock()
	err := saveDDNSConfigLocked(DDNSConfig{
		Enabled:         true,
		Provider:        "cloudflare",
		APIToken:        "test-cf-token",
		RecordName:      "vpn.example.com",
		TTL:             1,
		IntervalMinutes: 5,
	})
	ddnsMu.Unlock()
	if err != nil {
		t.Fatalf("failed to seed ddns config: %v", err)
	}

	cfg, err := syncDDNSNow(false)
	if err != nil {
		t.Fatalf("syncDDNSNow failed: %v", err)
	}
	if !updated || cfg.LastIP != "203.0.113.55" || cfg.LastStatus != "ok" || cfg.ZoneID != "zone123" {
		t.Fatalf("unexpected sync result: %+v (updated=%v)", cfg, updated)
	}

	masked := maskDDNSConfig(cfg)
	if masked.APIToken != "********" {
		t.Fatalf("expected masked token, got %q", masked.APIToken)
	}
}

func TestSanitizeCFToken(t *testing.T) {
	if got := sanitizeCFToken("  Bearer c-myapi123\n"); got != "c-myapi123" {
		t.Fatalf("expected c-myapi123, got %q", got)
	}
	if got := sanitizeCFToken("bearer   abc-xyz  "); got != "abc-xyz" {
		t.Fatalf("expected abc-xyz, got %q", got)
	}
}
