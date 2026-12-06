package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
)

// liveDeviceEnv connects the registry logic to the real system.
type liveDeviceEnv struct{}

func (liveDeviceEnv) Isolated() []isolatedNetwork {
	store, _ := loadDHCPConfig()
	nets := []isolatedNetwork{}
	for _, name := range guestInterfaceNames() {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			n := isolatedNetwork{
				Interface: name,
				Network:   &net.IPNet{IP: ipn.IP.Mask(ipn.Mask), Mask: ipn.Mask},
				RouterIP:  ipn.IP.To4(),
			}
			if store != nil {
				if c, ok := store.Configs[name]; ok && c.Enabled {
					n.PoolStart, n.PoolEnd = net.ParseIP(c.StartIP), net.ParseIP(c.EndIP)
				}
			}
			nets = append(nets, n)
			break // the first IPv4 address defines the network
		}
	}
	return nets
}

func (liveDeviceEnv) SourceNetworks() []SourceNetwork { return availableSourceNetworks() }

func (liveDeviceEnv) Clients() []ARPEntry { return collectNetworkClients() }

// LiveAddress returns the address a device is really using now: the ARP table first (it is
// live), then the newest DHCP lease (not live).
func (liveDeviceEnv) LiveAddress(mac string) (string, bool) {
	if arp, err := getARPTable(); err == nil {
		for _, e := range arp {
			if sameMAC(e.MAC, mac) && e.MAC != "00:00:00:00:00:00" {
				return e.IP, true
			}
		}
	}
	if leases, err := parseDHCPLeases(); err == nil {
		for _, l := range leases {
			if sameMAC(l.MAC, mac) {
				return l.IP, false
			}
		}
	}
	return "", false
}

func (liveDeviceEnv) StaticLeases() ([]StaticLease, error) {
	store, err := loadDHCPConfig()
	if err != nil {
		return nil, err
	}
	return store.StaticLeases, nil
}

func (liveDeviceEnv) SaveStaticLeases(leases []StaticLease) error {
	dhcpConfigMu.Lock()
	defer dhcpConfigMu.Unlock()

	store, err := loadDHCPConfig()
	if err != nil {
		return err
	}
	store.StaticLeases = leases
	if err := saveDHCPConfig(store); err != nil {
		return err
	}
	return regenerateDnsmasqDHCPConfig(store)
}

func (liveDeviceEnv) Label(mac string) string {
	_, name, _ := GetDeviceFingerprint(mac)
	return name
}

func (liveDeviceEnv) SetLabel(mac, label string) {
	key := strings.ToUpper(mac)
	deviceMetaMu.Lock()
	meta := deviceMetas[key]
	meta.MAC = key
	meta.Name = label
	deviceMetas[key] = meta
	deviceMetaMu.Unlock()
	saveDeviceMetas()
}

// writeAccessError turns an error from the registry logic into an HTTP response.
func writeAccessError(w http.ResponseWriter, err error) {
	var ae *accessError
	if errors.As(err, &ae) {
		http.Error(w, ae.Msg, ae.Status)
		return
	}
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func auditDevice(r *http.Request, action, mac string, ok bool) {
	logAuditEvent(getUsernameFromToken(r), "device_access."+action, mac, "", getClientIP(r), ok)
}

// GET /api/device-access
func listDeviceAccess(w http.ResponseWriter, r *http.Request) {
	env := liveDeviceEnv{}
	nets := []map[string]string{}
	for _, n := range env.Isolated() {
		nets = append(nets, map[string]string{"interface": n.Interface, "network": n.Network.String()})
	}
	sources := env.SourceNetworks()
	if sources == nil {
		sources = []SourceNetwork{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"devices":           accessDeviceViews(env),
		"isolated_networks": nets,
		"source_networks":   sources,
		"presets":           listDevicePresets(),
	})
}

// GET /api/device-access/candidates
func listDeviceCandidates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(accessCandidates(liveDeviceEnv{}))
}

// POST /api/device-access
func createDeviceAccess(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	dev, err := registerAccessDevice(liveDeviceEnv{}, req)
	if err != nil {
		auditDevice(r, "add", req.MAC, false)
		writeAccessError(w, err)
		return
	}
	auditDevice(r, "add", dev.MAC, true)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(dev)
}

// PUT /api/device-access?mac=...   body: {"label": "..."}
func renameDeviceAccess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label string `json:"label"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	mac := r.URL.Query().Get("mac")
	if err := renameAccessDevice(liveDeviceEnv{}, mac, req.Label); err != nil {
		auditDevice(r, "rename", mac, false)
		writeAccessError(w, err)
		return
	}
	auditDevice(r, "rename", mac, true)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

// PUT /api/device-access/rules?mac=...   body: {"enabled": true, "features": ["roku"], "source_networks": ["br0"], ...}
func configureDeviceAccessHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled          bool             `json:"enabled"`
		Features         []string         `json:"features"`
		SourceNetworks   []string         `json:"source_networks"`
		AllowedSourceIPs []string         `json:"allowed_source_ips"`
		ReservedIPv6     string           `json:"reserved_ipv6"`
		CustomRules      []CustomPortRule `json:"custom_rules"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	mac := r.URL.Query().Get("mac")
	updated, previous, err := configureAccessDeviceFull(liveDeviceEnv{}, mac, accessConfigUpdate{
		Enabled:          req.Enabled,
		Features:         req.Features,
		SourceNetworks:   req.SourceNetworks,
		AllowedSourceIPs: req.AllowedSourceIPs,
		ReservedIPv6:     req.ReservedIPv6,
		CustomRules:      req.CustomRules,
	})
	if err != nil {
		auditDevice(r, "configure", mac, false)
		writeAccessError(w, err)
		return
	}
	if !updated.Enabled || len(updated.SourceNetworks) == 0 {
		_, _, _ = stopLearnSession(updated.MAC, false)
	}
	if firewallManager != nil {
		if ferr := firewallManager.ApplyFirewallRules(true); ferr != nil {
			_ = restoreAccessDeviceConfig(previous)
			_ = firewallManager.ApplyFirewallRules(true)
			auditDevice(r, "configure", updated.MAC, false)
			respondSystemError(w, ErrNetworkRuleAddFailed, "Firewall rejected the change; it was not applied", ferr)
			return
		}
	}
	auditDevice(r, "configure", updated.MAC, true)
	if len(updated.CustomRules) > 0 || len(previous.CustomRules) > 0 ||
		len(updated.AllowedSourceIPs) > 0 || len(previous.AllowedSourceIPs) > 0 {
		auditDevice(r, "custom_rules", updated.MAC, true)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(updated)
}

// DELETE /api/device-access?mac=...
func deleteDeviceAccess(w http.ResponseWriter, r *http.Request) {
	mac := r.URL.Query().Get("mac")
	removed, err := removeAccessDevice(liveDeviceEnv{}, mac)
	if err != nil {
		auditDevice(r, "remove", mac, false)
		writeAccessError(w, err)
		return
	}
	_, wasLearning, _ := stopLearnSession(removed.MAC, false)
	if (removed.Enabled || wasLearning) && firewallManager != nil {
		_ = firewallManager.ApplyFirewallRules(true)
	}
	auditDevice(r, "remove", mac, true)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

// GET /api/device-access/learn?mac=...
func getDeviceAccessLearnHandler(w http.ResponseWriter, r *http.Request) {
	mac := r.URL.Query().Get("mac")
	view, err := getLearnSessionView(mac)
	if err != nil {
		writeAccessError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(view)
}

// POST /api/device-access/learn?mac=...
func startDeviceAccessLearnHandler(w http.ResponseWriter, r *http.Request) {
	mac := r.URL.Query().Get("mac")
	view, err := startLearnSession(liveDeviceEnv{}, mac)
	if err != nil {
		auditDevice(r, "learn_start", mac, false)
		writeAccessError(w, err)
		return
	}
	auditDevice(r, "learn_start", view.MAC, true)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(view)
}

// DELETE /api/device-access/learn?mac=...
func stopDeviceAccessLearnHandler(w http.ResponseWriter, r *http.Request) {
	mac := r.URL.Query().Get("mac")
	view, _, err := stopLearnSession(mac, true)
	if err != nil {
		auditDevice(r, "learn_stop", mac, false)
		writeAccessError(w, err)
		return
	}
	auditDevice(r, "learn_stop", view.MAC, true)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(view)
}

// POST /api/device-access/wake?mac=...
func wakeDeviceAccessHandler(w http.ResponseWriter, r *http.Request) {
	mac, err := normalizeMAC(r.URL.Query().Get("mac"))
	if err != nil {
		auditDevice(r, "wake", r.URL.Query().Get("mac"), false)
		writeAccessError(w, err)
		return
	}
	deviceAccessMu.Lock()
	ensureDeviceAccessLoadedLocked()
	idx := findAccessDeviceLocked(mac)
	if idx < 0 {
		deviceAccessMu.Unlock()
		auditDevice(r, "wake", mac, false)
		writeAccessError(w, notFound("this device is not registered"))
		return
	}
	dev := deviceAccess.Devices[idx]
	deviceAccessMu.Unlock()

	if err := SendWakeOnLANOnInterface(dev.MAC, dev.Interface); err != nil {
		auditDevice(r, "wake", dev.MAC, false)
		respondSystemError(w, ErrGenericInternalError, "Failed to send Wake-on-LAN packet", err)
		return
	}
	auditDevice(r, "wake", dev.MAC, true)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":    "success",
		"mac":       dev.MAC,
		"interface": dev.Interface,
	})
}
