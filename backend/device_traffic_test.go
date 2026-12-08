package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetDeviceTrafficHandler(t *testing.T) {
	// Populate state for dummy device
	deviceTrafficMu.Lock()
	deviceTrafficMap["192.168.1.105"] = &deviceTrafficState{
		RxBytes: 5000,
		TxBytes: 2000,
		RxRate:  500,
		TxRate:  200,
	}
	deviceTrafficDay["192.168.1.105"] = 7000
	deviceTrafficMu.Unlock()

	defer func() {
		deviceTrafficMu.Lock()
		delete(deviceTrafficMap, "192.168.1.105")
		delete(deviceTrafficDay, "192.168.1.105")
		deviceTrafficMu.Unlock()
	}()

	req, err := http.NewRequest("GET", "/api/traffic/devices", nil)
	if err != nil {
		t.Fatalf("Failed to create request: %v", err)
	}

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(getDeviceTraffic)
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", rr.Code)
	}

	var entries []DeviceTrafficEntry
	if err := json.Unmarshal(rr.Body.Bytes(), &entries); err != nil {
		t.Fatalf("Failed to unmarshal response: %v", err)
	}

	found := false
	for _, entry := range entries {
		if entry.IP == "192.168.1.105" {
			found = true
			if entry.RxBytes != 5000 || entry.TxBytes != 2000 {
				t.Errorf("Unexpected byte counts: rx=%d, tx=%d", entry.RxBytes, entry.TxBytes)
			}
		}
	}

	if !found {
		t.Errorf("Expected IP 192.168.1.105 to be present in device traffic output")
	}
}

func TestBuildDeviceTrafficEntriesUsesCustomDeviceNames(t *testing.T) {
	macCustom := "AA:BB:CC:11:22:33"
	macVendor := "11:22:33:44:55:66"
	macUnknown := "DE:AD:BE:EF:00:01"

	deviceMetaMu.Lock()
	deviceMetas[macCustom] = DeviceMeta{MAC: macCustom, Name: "Living Room Lamp", Type: "iot"}
	deviceMetaMu.Unlock()

	ouiDataMu.Lock()
	prevVendor, hadVendor := ouiData["11:22:33"]
	prevOUIEnabled := ouiEnabled
	ouiData["11:22:33"] = "Acme Smart Inc"
	ouiEnabled = true
	ouiDataMu.Unlock()

	deviceTrafficMu.Lock()
	deviceTrafficMap["192.168.3.20"] = &deviceTrafficState{RxBytes: 100}
	deviceTrafficMap["192.168.3.21"] = &deviceTrafficState{RxBytes: 200}
	deviceTrafficMap["192.168.3.22"] = &deviceTrafficState{RxBytes: 300}
	deviceTrafficMu.Unlock()

	defer func() {
		deviceMetaMu.Lock()
		delete(deviceMetas, macCustom)
		deviceMetaMu.Unlock()

		ouiDataMu.Lock()
		if hadVendor {
			ouiData["11:22:33"] = prevVendor
		} else {
			delete(ouiData, "11:22:33")
		}
		ouiEnabled = prevOUIEnabled
		ouiDataMu.Unlock()

		deviceTrafficMu.Lock()
		delete(deviceTrafficMap, "192.168.3.20")
		delete(deviceTrafficMap, "192.168.3.21")
		delete(deviceTrafficMap, "192.168.3.22")
		deviceTrafficMu.Unlock()
	}()

	known := make(map[string]trafficDevInfo)
	// DHCP gives MAC + generic hostname; incomplete ARP 00:00:00:00:00:00 must not clobber MAC
	mergeTrafficDevInfo(known, "192.168.3.20", "aa:bb:cc:11:22:33", "ESP_98AB12")
	mergeTrafficDevInfo(known, "192.168.3.20", "00:00:00:00:00:00", "")
	// No hostname, known OUI vendor -> Vendor (IP)
	mergeTrafficDevInfo(known, "192.168.3.21", macVendor, "*")
	// No hostname, unknown OUI -> Device (IP)
	mergeTrafficDevInfo(known, "192.168.3.22", macUnknown, "")

	entries := buildDeviceTrafficEntries(known)
	byIP := make(map[string]DeviceTrafficEntry, len(entries))
	for _, e := range entries {
		byIP[e.IP] = e
	}

	if got := byIP["192.168.3.20"].Hostname; got != "Living Room Lamp" {
		t.Errorf("192.168.3.20 Hostname = %q, want %q", got, "Living Room Lamp")
	}
	if got := byIP["192.168.3.20"].MAC; got != "aa:bb:cc:11:22:33" {
		t.Errorf("192.168.3.20 MAC = %q, want %q", got, "aa:bb:cc:11:22:33")
	}
	if got := byIP["192.168.3.21"].Hostname; got != "Acme Smart Inc (192.168.3.21)" {
		t.Errorf("192.168.3.21 Hostname = %q, want %q", got, "Acme Smart Inc (192.168.3.21)")
	}
	if got := byIP["192.168.3.22"].Hostname; got != "Device (192.168.3.22)" {
		t.Errorf("192.168.3.22 Hostname = %q, want %q", got, "Device (192.168.3.22)")
	}
}

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"192.168.1.10", true},
		{"169.254.1.5", true},
		{"172.15.255.254", false},
		{"172.32.0.1", false},
		{"172.69.11.224", false},
		{"8.8.8.8", false},
		{"fe80::b5d2:2aff:4558:4796", false},
		{"fd00::1", true},
		{"not-an-ip", false},
	}
	for _, tc := range cases {
		if got := isPrivateIP(tc.ip); got != tc.want {
			t.Errorf("isPrivateIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestBuildDeviceTrafficEntriesExcludesRouterIPs(t *testing.T) {
	deviceTrafficMu.Lock()
	deviceTrafficMap["192.168.3.1"] = &deviceTrafficState{RxBytes: 500}
	deviceTrafficMap["192.168.3.50"] = &deviceTrafficState{RxBytes: 900}
	deviceTrafficMu.Unlock()

	defer func() {
		deviceTrafficMu.Lock()
		delete(deviceTrafficMap, "192.168.3.1")
		delete(deviceTrafficMap, "192.168.3.50")
		deviceTrafficMu.Unlock()
	}()

	known := make(map[string]trafficDevInfo)
	mergeTrafficDevInfo(known, "192.168.3.1", "00:11:22:33:44:01", "router")
	mergeTrafficDevInfo(known, "192.168.3.50", "00:11:22:33:44:50", "laptop")

	entries := buildDeviceTrafficEntriesExcluding(known, map[string]bool{"192.168.3.1": true})
	for _, e := range entries {
		if e.IP == "192.168.3.1" {
			t.Fatalf("expected router interface IP 192.168.3.1 to be excluded")
		}
	}

	foundClient := false
	for _, e := range entries {
		if e.IP == "192.168.3.50" {
			foundClient = true
		}
	}
	if !foundClient {
		t.Errorf("expected client IP 192.168.3.50 to remain in entries")
	}
}
