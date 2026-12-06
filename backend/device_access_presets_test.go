package main

import "testing"

func TestDevicePresetCatalogAndDeduplication(t *testing.T) {
	presets := listDevicePresets()
	if len(presets) < 2 {
		t.Fatalf("expected at least roku and google_cast presets, got %+v", presets)
	}

	roku, ok := presetByID("roku")
	if !ok || !roku.Verified || roku.Discovery != "ssdp_roku" {
		t.Fatalf("unexpected roku preset: %+v ok=%v", roku, ok)
	}
	cast, ok := presetByID("google_cast")
	if !ok || cast.Verified || cast.Discovery != "mdns_googlecast" {
		t.Fatalf("google_cast preset must exist and stay unverified until hardware-tested: %+v ok=%v", cast, ok)
	}
	if !isKnownDeviceFeature("roku_private_listening") || isKnownDeviceFeature("unknown_proto") {
		t.Fatal("unexpected isKnownDeviceFeature behavior")
	}

	dev := AccessDevice{
		Enabled:  true,
		Features: []string{"roku", "roku_private_listening", "google_cast"},
	}
	active := activePresetsForDevice(dev)
	if len(active) != 2 || active[0].ID != "roku" || active[1].ID != "google_cast" {
		t.Fatalf("unexpected deduplicated active presets: %+v", active)
	}
	if !deviceHasDiscovery(dev, "ssdp_roku") || !deviceHasDiscovery(dev, "mdns_googlecast") {
		t.Fatal("deviceHasDiscovery failed for multi-preset device")
	}
}
