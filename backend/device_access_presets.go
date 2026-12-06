package main

import (
	"fmt"
	"strings"
)

// PresetPortRule describes a single scoped nftables rule required by a Device Access preset.
type PresetPortRule struct {
	Direction string `json:"direction"`           // "source_to_device" | "device_to_source" | "device_to_router"
	Proto     string `json:"proto"`               // "tcp" | "udp"
	SrcPorts  string `json:"src_ports,omitempty"` // optional nft port/set/range expression
	DstPorts  string `json:"dst_ports,omitempty"` // optional nft port/set/range expression
	IPv6      bool   `json:"ipv6,omitempty"`      // also emit scoped ip6 forward rules when both sides have global/ULA IPv6
	Label     string `json:"label"`
}

// DevicePreset defines a data-driven integration profile (discovery method + firewall holes).
type DevicePreset struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	ShortName    string           `json:"short_name"`
	Description  string           `json:"description"`
	Discovery    string           `json:"discovery"` // "ssdp_roku" | "mdns_googlecast" | "mdns_home_assistant" | "mdns_matter"
	MDNSServices []string         `json:"-"`
	Verified     bool             `json:"verified"`
	VerifiedOn   string           `json:"verified_on,omitempty"`
	Input        []PresetPortRule `json:"-"`
	Forward      []PresetPortRule `json:"-"`
}

var devicePresetCatalog = []DevicePreset{
	{
		ID:          "roku",
		Name:        "Enable Roku Remote Control",
		ShortName:   "Roku remote",
		Description: "Allows Roku apps on selected LAN networks to discover, wake, control (port 8060), and use private listening audio with this TV.",
		Discovery:   "ssdp_roku",
		Verified:    true,
		VerifiedOn:  "Roku TV (2026-12-06)",
		Input: []PresetPortRule{
			{Direction: "device_to_router", Proto: "udp", SrcPorts: "1900", Label: "discovery"},
		},
		Forward: []PresetPortRule{
			{Direction: "source_to_device", Proto: "tcp", DstPorts: "8060", Label: "roku"},
			{Direction: "source_to_device", Proto: "udp", DstPorts: "{ 7, 9 }", Label: "wol"},
			{Direction: "device_to_source", Proto: "udp", SrcPorts: "1024-65535", DstPorts: "1024-65535", Label: "roku private listening"},
		},
	},
	{
		ID:           "google_cast",
		Name:         "Google Cast (Smart Clocks / Nest Hub)",
		ShortName:    "Google Cast",
		Description:  "Allows phones on selected LAN networks to discover and cast to this device (mDNS + TCP 8008, 8009, 8443 + UDP 32768-61000).",
		Discovery:    "mdns_googlecast",
		MDNSServices: []string{mdnsCastService},
		Verified:     true,
		VerifiedOn:   "Google Nest Hub (2026-12-06)",
		Input: []PresetPortRule{
			{Direction: "device_to_router", Proto: "udp", SrcPorts: "5353", Label: "mdns"},
		},
		Forward: []PresetPortRule{
			{Direction: "source_to_device", Proto: "tcp", DstPorts: "{ 8008, 8009, 8443 }", Label: "google cast"},
			{Direction: "source_to_device", Proto: "udp", DstPorts: "32768-61000", Label: "google cast media"},
		},
	},
	{
		ID:          "tuya_local",
		Name:        "Merkury / Tuya Local Control",
		ShortName:   "Tuya local",
		Description: "Allows local control of Merkury / Tuya smart bulbs and plugs from selected LAN networks (TCP 6668 + UDP 6666-6667). Cloud-only devices work over Guest/IoT internet without this.",
		Verified:    false,
		Forward: []PresetPortRule{
			{Direction: "source_to_device", Proto: "tcp", DstPorts: "6668", Label: "tuya local"},
			{Direction: "source_to_device", Proto: "udp", DstPorts: "{ 6666, 6667 }", Label: "tuya discovery"},
			{Direction: "device_to_source", Proto: "udp", DstPorts: "{ 6666, 6667 }", Label: "tuya status"},
		},
	},
	{
		ID:           "home_assistant",
		Name:         "Home Assistant Web / Companion",
		ShortName:    "Home Assistant",
		Description:  "Allows phones or computers on selected LAN networks to discover and open Home Assistant hosted on an isolated network (mDNS + TCP 8123).",
		Discovery:    "mdns_home_assistant",
		MDNSServices: []string{"_home-assistant._tcp.local"},
		Verified:     false,
		Input: []PresetPortRule{
			{Direction: "device_to_router", Proto: "udp", SrcPorts: "5353", Label: "mdns"},
		},
		Forward: []PresetPortRule{
			{Direction: "source_to_device", Proto: "tcp", DstPorts: "8123", Label: "home assistant"},
		},
	},
	{
		ID:           "matter",
		Name:         "Matter / Thread Device",
		ShortName:    "Matter",
		Description:  "Allows Matter commissioning and control across selected LAN networks (IPv4 & IPv6 mDNS + TCP/UDP 5540).",
		Discovery:    "mdns_matter",
		MDNSServices: []string{"_matter._tcp.local", "_matterc._udp.local", "_matterd._udp.local"},
		Verified:     false,
		Input: []PresetPortRule{
			{Direction: "device_to_router", Proto: "udp", SrcPorts: "5353", IPv6: true, Label: "mdns"},
		},
		Forward: []PresetPortRule{
			{Direction: "source_to_device", Proto: "tcp", DstPorts: "5540", IPv6: true, Label: "matter"},
			{Direction: "source_to_device", Proto: "udp", DstPorts: "5540", IPv6: true, Label: "matter"},
			{Direction: "device_to_source", Proto: "udp", DstPorts: "5540", IPv6: true, Label: "matter notify"},
		},
	},
}

func listDevicePresets() []DevicePreset {
	out := make([]DevicePreset, len(devicePresetCatalog))
	copy(out, devicePresetCatalog)
	return out
}

func presetByID(id string) (DevicePreset, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range devicePresetCatalog {
		if p.ID == id {
			return p, true
		}
	}
	return DevicePreset{}, false
}

// isKnownDeviceFeature accepts all catalog preset IDs plus the legacy roku_private_listening flag.
func isKnownDeviceFeature(id string) bool {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "roku_private_listening" {
		return true
	}
	_, ok := presetByID(id)
	return ok
}

// activePresetsForDevice returns deduplicated catalog presets enabled on d in catalog order.
func activePresetsForDevice(d AccessDevice) []DevicePreset {
	if !d.Enabled {
		return nil
	}
	enabledIDs := make(map[string]bool, len(d.Features))
	for _, raw := range d.Features {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "roku_private_listening" {
			id = "roku"
		}
		enabledIDs[id] = true
	}
	var out []DevicePreset
	for _, p := range devicePresetCatalog {
		if enabledIDs[p.ID] {
			out = append(out, p)
		}
	}
	return out
}

func deviceHasDiscovery(d AccessDevice, discoveryKind string) bool {
	for _, p := range activePresetsForDevice(d) {
		if p.Discovery == discoveryKind {
			return true
		}
	}
	return false
}

func deviceMDNSServices(d AccessDevice) []string {
	var services []string
	seen := map[string]bool{}
	for _, p := range activePresetsForDevice(d) {
		for _, svc := range p.MDNSServices {
			if !seen[svc] {
				seen[svc] = true
				services = append(services, svc)
			}
		}
	}
	return services
}

func deviceHasMDNS(d AccessDevice) bool {
	return len(deviceMDNSServices(d)) > 0
}

func formatPresetPortRuleExpr(r PresetPortRule) string {
	var parts []string
	if r.SrcPorts != "" {
		parts = append(parts, fmt.Sprintf("%s sport %s", r.Proto, r.SrcPorts))
	}
	if r.DstPorts != "" {
		parts = append(parts, fmt.Sprintf("%s dport %s", r.Proto, r.DstPorts))
	}
	if len(parts) == 0 {
		return r.Proto
	}
	return strings.Join(parts, " ")
}
