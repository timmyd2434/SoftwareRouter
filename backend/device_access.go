package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Device access, milestone 1: a registry of devices that live on isolated (Guest/IoT) networks.
//
// Registering a device gives it a fixed address (a DHCP reservation that the backend picks and
// creates) and a label. Nothing in the firewall changes in this milestone; later milestones attach
// features (such as a Roku remote) to registered devices. See docs/DEVICE_ACCESS.md.
//
// A device is identified by its MAC address. Its label is stored in the existing per-MAC device
// metadata (the same name the DHCP page shows), so there is one source of truth for names. Its
// reservation goes into the existing static-lease store, so it also appears on the DHCP page.

const (
	maxCustomRulesPerDevice = 8
	maxCustomPortRangeSpan  = 1000
	maxAllowedSourceIPs     = 8
)

// CustomPortRule describes an opt-in, bounded custom port forward rule for an isolated device.
type CustomPortRule struct {
	Direction string `json:"direction"`          // "source_to_device" | "device_to_source"
	Proto     string `json:"proto"`              // "tcp" | "udp"
	Port      int    `json:"port"`               // 1..65535
	PortEnd   int    `json:"port_end,omitempty"` // optional inclusive upper bound (span <= 1000)
}

// AccessDevice is one registered device.
type AccessDevice struct {
	MAC        string `json:"mac"`         // lower-case, the device's identity
	Interface  string `json:"interface"`   // the isolated interface it lives on, e.g. eno1.20
	ReservedIP string `json:"reserved_ip"` // its fixed IPv4 address
	// ReservationManaged is true when this feature created the DHCP reservation, and so removes it
	// again. A reservation the user made by hand is never deleted by this feature.
	ReservationManaged bool             `json:"reservation_managed"`
	AddedAt            string           `json:"added_at"`
	Enabled            bool             `json:"enabled,omitempty"`
	Features           []string         `json:"features,omitempty"`
	SourceNetworks     []string         `json:"source_networks,omitempty"`
	AllowedSourceIPs   []string         `json:"allowed_source_ips,omitempty"`
	ReservedIPv6       string           `json:"reserved_ipv6,omitempty"`
	CustomRules        []CustomPortRule `json:"custom_rules,omitempty"`
}

func hasAccessFeature(d AccessDevice, feature string) bool {
	feature = strings.ToLower(strings.TrimSpace(feature))
	for _, f := range d.Features {
		if strings.EqualFold(strings.TrimSpace(f), feature) {
			return true
		}
	}
	return false
}

// isRandomizedMAC reports whether a canonical MAC has the locally administered unicast bit set.
func isRandomizedMAC(mac string) bool {
	clean := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(mac)), ":", "")
	clean = strings.ReplaceAll(clean, "-", "")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) == 0 {
		return false
	}
	return b[0]&0x02 != 0 && b[0]&0x01 == 0
}

type deviceAccessStore struct {
	Devices []AccessDevice `json:"devices"`
}

const maxAccessDevices = 64

var (
	deviceAccessPath   = "/etc/softrouter/device_access.json"
	deviceAccessMu     sync.Mutex // serialises every change and protects the fields below
	deviceAccess       = deviceAccessStore{Devices: []AccessDevice{}}
	deviceAccessLoaded bool
)

// accessError carries the HTTP status a failure should produce.
type accessError struct {
	Status int
	Msg    string
}

func (e *accessError) Error() string { return e.Msg }

func badRequest(format string, a ...interface{}) error {
	return &accessError{400, fmt.Sprintf(format, a...)}
}
func notFound(format string, a ...interface{}) error {
	return &accessError{404, fmt.Sprintf(format, a...)}
}
func conflict(format string, a ...interface{}) error {
	return &accessError{409, fmt.Sprintf(format, a...)}
}
func internalErr(format string, a ...interface{}) error {
	return &accessError{500, fmt.Sprintf(format, a...)}
}

// ---------------------------------------------------------------- storage

func ensureDeviceAccessLoadedLocked() {
	if deviceAccessLoaded {
		return
	}
	deviceAccessLoaded = true
	data, err := os.ReadFile(deviceAccessPath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("Error loading device access registry: %v", err)
		}
		return
	}
	var tmp deviceAccessStore
	if err := json.Unmarshal(data, &tmp); err != nil {
		// Never wipe what is already in memory because of a damaged file.
		log.Printf("Error parsing device access registry %s: %v", deviceAccessPath, err)
		return
	}
	if tmp.Devices == nil {
		tmp.Devices = []AccessDevice{}
	}
	deviceAccess = tmp
}

func saveDeviceAccessLocked() error {
	data, err := json.MarshalIndent(deviceAccess, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(deviceAccessPath), 0750); err != nil {
		return err
	}
	return writeFileAtomic(deviceAccessPath, data, 0600)
}

func findAccessDeviceLocked(mac string) int {
	for i, d := range deviceAccess.Devices {
		if d.MAC == mac {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------- validation

var accessMACRe = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

// normalizeMAC returns the canonical lower-case colon form, or an error.
func normalizeMAC(s string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(s))
	m = strings.ReplaceAll(m, "-", ":")
	if !accessMACRe.MatchString(m) {
		return "", badRequest("invalid MAC address")
	}
	b, err := hex.DecodeString(strings.ReplaceAll(m, ":", ""))
	if err != nil {
		return "", badRequest("invalid MAC address")
	}
	if b[0]&1 == 1 {
		return "", badRequest("a multicast address cannot belong to a device")
	}
	if m == "00:00:00:00:00:00" {
		return "", badRequest("invalid MAC address")
	}
	return m, nil
}

const maxLabelRunes = 64

// validateLabel trims the label and rejects empty, over-long and control-character labels.
func validateLabel(s string) (string, error) {
	label := strings.TrimSpace(s)
	if label == "" {
		return "", badRequest("a label is required")
	}
	if len([]rune(label)) > maxLabelRunes {
		return "", badRequest("the label is too long (max %d characters)", maxLabelRunes)
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return "", badRequest("the label contains invalid characters")
		}
	}
	return label, nil
}

var hostnameJunkRe = regexp.MustCompile(`[^a-z0-9]+`)

// deviceHostname derives a DNS-safe hostname for the DHCP reservation from a label.
func deviceHostname(label, mac string) string {
	h := hostnameJunkRe.ReplaceAllString(strings.ToLower(label), "-")
	h = strings.Trim(h, "-")
	if len(h) > 40 {
		h = strings.Trim(h[:40], "-")
	}
	if h == "" {
		suffix := strings.ReplaceAll(mac, ":", "")
		if len(suffix) >= 6 {
			suffix = suffix[len(suffix)-6:]
		}
		h = "device-" + suffix
	}
	return h
}

// uniqueHostname avoids giving two reservations the same name.
func uniqueHostname(base string, leases []StaticLease) string {
	taken := map[string]bool{}
	for _, l := range leases {
		taken[strings.ToLower(l.Hostname)] = true
	}
	if !taken[base] {
		return base
	}
	for i := 2; i < 1000; i++ {
		if cand := fmt.Sprintf("%s-%d", base, i); !taken[cand] {
			return cand
		}
	}
	return base
}

// ---------------------------------------------------------------- picking an address

func ipv4ToU32(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3]), true
}

func u32ToIPv4(n uint32) net.IP {
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).To4()
}

// pickReservedIP chooses the address for a new reservation: the lowest free address above the
// DHCP pool, so it can never collide with a dynamic lease. If nothing is free above the pool it
// tries below the pool; with no pool it starts at the bottom of the network. It skips the network
// and broadcast addresses, the router's own address and every address in used. It does not probe
// the network: "used" must come from the reservations, leases and ARP table.
func pickReservedIP(network *net.IPNet, router, poolStart, poolEnd net.IP, used map[string]bool) (net.IP, error) {
	base, ok := ipv4ToU32(network.IP)
	if !ok {
		return nil, fmt.Errorf("only IPv4 networks are supported")
	}
	ones, bits := network.Mask.Size()
	if bits != 32 || ones > 30 {
		return nil, fmt.Errorf("the network %s is too small for reservations", network)
	}
	mask := uint32(0xffffffff) << (32 - uint(ones))
	base &= mask
	first, last := base+1, (base|^mask)-1

	free := func(a uint32) bool {
		ip := u32ToIPv4(a)
		if router != nil && ip.Equal(router) {
			return false
		}
		return !used[ip.String()]
	}
	scan := func(from, to uint32) net.IP {
		if from < first {
			from = first
		}
		if to > last {
			to = last
		}
		for a := from; a <= to && a >= from; a++ {
			if free(a) {
				return u32ToIPv4(a)
			}
			if a == to {
				break
			}
		}
		return nil
	}

	ps, pok := ipv4ToU32(poolStart)
	pe, eok := ipv4ToU32(poolEnd)
	if pok && eok && ps <= pe && ps >= first && pe <= last {
		if ip := scan(pe+1, last); ip != nil {
			return ip, nil
		}
		if ps > first {
			if ip := scan(first, ps-1); ip != nil {
				return ip, nil
			}
		}
		return nil, fmt.Errorf("no free address outside the DHCP pool on %s", network)
	}
	if ip := scan(first, last); ip != nil {
		return ip, nil
	}
	return nil, fmt.Errorf("no free address on %s", network)
}

func hasLeaseFor(leases []StaticLease, mac string) bool {
	for _, l := range leases {
		if sameMAC(l.MAC, mac) {
			return true
		}
	}
	return false
}

// adoptableAddress returns the address a device is using right now when it can simply be made its
// fixed address, or nil. It must be a live address (seen in the ARP table), inside the network,
// not the network, broadcast or router address, not reserved for another device, and not held by
// another device according to the leases and ARP table. Pool addresses are allowed because dnsmasq
// excludes dhcp-host reservations from dynamic allocation once written.
func adoptableAddress(env deviceEnv, mac string, n *isolatedNetwork, leases []StaticLease) net.IP {
	liveStr, active := env.LiveAddress(mac)
	if !active || liveStr == "" {
		return nil
	}
	v4 := net.ParseIP(liveStr).To4()
	if v4 == nil || !n.contains(v4) {
		return nil
	}
	ones, bits := n.Network.Mask.Size()
	base, ok := ipv4ToU32(n.Network.IP)
	addr, _ := ipv4ToU32(v4)
	if !ok || bits != 32 || ones > 30 {
		return nil
	}
	mask := uint32(0xffffffff) << (32 - uint(ones))
	if addr == base&mask || addr == (base&mask)|^mask {
		return nil
	}
	if n.RouterIP != nil && v4.Equal(n.RouterIP) {
		return nil
	}
	for _, l := range leases {
		if l.IP == v4.String() && !sameMAC(l.MAC, mac) {
			return nil
		}
	}
	for _, c := range env.Clients() {
		if c.IP == v4.String() && !sameMAC(c.MAC, mac) {
			return nil
		}
	}
	return v4
}

// ---------------------------------------------------------------- environment

// isolatedNetwork describes one isolated (Guest/IoT) network.
type isolatedNetwork struct {
	Interface string
	Network   *net.IPNet
	RouterIP  net.IP
	PoolStart net.IP // nil when DHCP is not enabled on this network
	PoolEnd   net.IP
}

// deviceEnv is everything the registry needs from the rest of the system, so the logic can be
// tested without dnsmasq, real interfaces or the network.
type deviceEnv interface {
	Isolated() []isolatedNetwork
	SourceNetworks() []SourceNetwork
	Clients() []ARPEntry
	LiveAddress(mac string) (ip string, active bool)
	StaticLeases() ([]StaticLease, error)
	SaveStaticLeases([]StaticLease) error
	Label(mac string) string
	SetLabel(mac, label string)
}

func (n isolatedNetwork) contains(ip net.IP) bool { return n.Network != nil && n.Network.Contains(ip) }

func networkByName(nets []isolatedNetwork, name string) *isolatedNetwork {
	for i := range nets {
		if nets[i].Interface == name {
			return &nets[i]
		}
	}
	return nil
}

func networkForIP(nets []isolatedNetwork, ip net.IP) *isolatedNetwork {
	for i := range nets {
		if nets[i].contains(ip) {
			return &nets[i]
		}
	}
	return nil
}

func sameMAC(a, b string) bool { return strings.EqualFold(a, b) }

// ---------------------------------------------------------------- operations

type registerRequest struct {
	MAC       string `json:"mac"`
	Label     string `json:"label"`
	Interface string `json:"interface"` // optional when the device has been seen on an isolated network
}

// registerAccessDevice registers a device and makes sure it has a fixed address.
func registerAccessDevice(env deviceEnv, req registerRequest) (AccessDevice, error) {
	mac, err := normalizeMAC(req.MAC)
	if err != nil {
		return AccessDevice{}, err
	}
	label, err := validateLabel(req.Label)
	if err != nil {
		return AccessDevice{}, err
	}

	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()

	if len(deviceAccess.Devices) >= maxAccessDevices {
		return AccessDevice{}, badRequest("too many devices (max %d)", maxAccessDevices)
	}
	if findAccessDeviceLocked(mac) >= 0 {
		return AccessDevice{}, conflict("this device is already registered")
	}

	nets := env.Isolated()
	if len(nets) == 0 {
		return AccessDevice{}, badRequest("no network is labelled Guest or IoT yet; label one on the Interfaces page first")
	}

	var net4 *isolatedNetwork
	if req.Interface != "" {
		if net4 = networkByName(nets, req.Interface); net4 == nil {
			return AccessDevice{}, badRequest("%s is not an isolated network", req.Interface)
		}
	} else {
		for _, c := range env.Clients() {
			if !sameMAC(c.MAC, mac) {
				continue
			}
			if ip := net.ParseIP(c.IP); ip != nil {
				if n := networkForIP(nets, ip); n != nil {
					net4 = n
					break
				}
			}
		}
		if net4 == nil {
			return AccessDevice{}, badRequest("this device has not been seen on an isolated network; choose which network it is on")
		}
	}

	original, err := env.StaticLeases()
	if err != nil {
		return AccessDevice{}, internalErr("could not read the DHCP reservations")
	}
	leases := append([]StaticLease(nil), original...)

	var reserved net.IP
	managed := false
	for _, l := range leases {
		if !sameMAC(l.MAC, mac) {
			continue
		}
		ip := net.ParseIP(l.IP)
		if ip == nil || !net4.contains(ip) {
			return AccessDevice{}, conflict("this device already has a DHCP reservation (%s) on a different network", l.IP)
		}
		reserved = ip.To4() // keep the user's own reservation and never delete it later
		break
	}
	if reserved == nil {
		// Best case: the device already uses a suitable address, so keep it. Nothing then has to
		// change on the device and no reconnect is needed.
		reserved = adoptableAddress(env, mac, net4, leases)
	}
	if reserved == nil {
		used := map[string]bool{}
		for _, l := range leases {
			used[l.IP] = true
		}
		for _, c := range env.Clients() {
			if c.IP != "" {
				used[c.IP] = true
			}
		}
		for _, n := range nets {
			if n.RouterIP != nil {
				used[n.RouterIP.String()] = true
			}
		}
		reserved, err = pickReservedIP(net4.Network, net4.RouterIP, net4.PoolStart, net4.PoolEnd, used)
		if err != nil {
			return AccessDevice{}, conflict("%v", err)
		}
	}
	if !hasLeaseFor(leases, mac) {
		leases = append(leases, StaticLease{MAC: mac, IP: reserved.String(), Hostname: uniqueHostname(deviceHostname(label, mac), leases)})
		if err := env.SaveStaticLeases(leases); err != nil {
			return AccessDevice{}, internalErr("could not save the DHCP reservation")
		}
		managed = true
	}

	env.SetLabel(mac, label)
	dev := AccessDevice{
		MAC:                mac,
		Interface:          net4.Interface,
		ReservedIP:         reserved.String(),
		ReservationManaged: managed,
		AddedAt:            time.Now().Format(time.RFC3339),
	}
	deviceAccess.Devices = append(deviceAccess.Devices, dev)
	if err := saveDeviceAccessLocked(); err != nil {
		deviceAccess.Devices = deviceAccess.Devices[:len(deviceAccess.Devices)-1]
		if managed {
			_ = env.SaveStaticLeases(original) // undo the reservation we just made
		}
		return AccessDevice{}, internalErr("could not save the device registry")
	}
	return dev, nil
}

// removeAccessDevice unregisters a device. A reservation this feature created is removed with it;
// one the user made by hand, or changed since, is left alone.
func removeAccessDevice(env deviceEnv, macIn string) (AccessDevice, error) {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return AccessDevice{}, err
	}
	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()

	idx := findAccessDeviceLocked(mac)
	if idx < 0 {
		return AccessDevice{}, notFound("this device is not registered")
	}
	dev := deviceAccess.Devices[idx]

	var original []StaticLease
	removedLease := false
	if dev.ReservationManaged {
		original, err = env.StaticLeases()
		if err != nil {
			return AccessDevice{}, internalErr("could not read the DHCP reservations")
		}
		kept := make([]StaticLease, 0, len(original))
		for _, l := range original {
			if sameMAC(l.MAC, mac) && l.IP == dev.ReservedIP {
				removedLease = true
				continue
			}
			kept = append(kept, l)
		}
		if removedLease {
			if err := env.SaveStaticLeases(kept); err != nil {
				return AccessDevice{}, internalErr("could not remove the DHCP reservation")
			}
		}
	}

	previous := append([]AccessDevice(nil), deviceAccess.Devices...)
	deviceAccess.Devices = append(deviceAccess.Devices[:idx:idx], deviceAccess.Devices[idx+1:]...)
	if err := saveDeviceAccessLocked(); err != nil {
		deviceAccess.Devices = previous
		if removedLease {
			_ = env.SaveStaticLeases(original)
		}
		return AccessDevice{}, internalErr("could not save the device registry")
	}
	return dev, nil
}

type accessConfigUpdate struct {
	Enabled          bool
	Features         []string
	SourceNetworks   []string
	AllowedSourceIPs []string
	ReservedIPv6     string
	CustomRules      []CustomPortRule
	PreserveAdvanced bool // used by 5-arg configureAccessDevice helper
}

func validateAndNormalizeCustomRules(in []CustomPortRule) ([]CustomPortRule, error) {
	if len(in) > maxCustomRulesPerDevice {
		return nil, badRequest("too many custom port rules (max %d)", maxCustomRulesPerDevice)
	}
	type ruleKey struct {
		dir, proto string
		p1, p2     int
	}
	seen := map[ruleKey]bool{}
	out := make([]CustomPortRule, 0, len(in))
	for _, r := range in {
		dir := strings.ToLower(strings.TrimSpace(r.Direction))
		if dir != "source_to_device" && dir != "device_to_source" {
			return nil, badRequest("invalid custom rule direction %q", r.Direction)
		}
		proto := strings.ToLower(strings.TrimSpace(r.Proto))
		if proto != "tcp" && proto != "udp" {
			return nil, badRequest("invalid custom rule protocol %q", r.Proto)
		}
		if r.Port < 1 || r.Port > 65535 {
			return nil, badRequest("custom port %d must be between 1 and 65535", r.Port)
		}
		pEnd := r.PortEnd
		if pEnd != 0 {
			if pEnd < r.Port || pEnd > 65535 {
				return nil, badRequest("custom port range %d-%d is invalid", r.Port, pEnd)
			}
			if pEnd-r.Port > maxCustomPortRangeSpan {
				return nil, badRequest("custom port range %d-%d exceeds max span %d", r.Port, pEnd, maxCustomPortRangeSpan)
			}
			if pEnd == r.Port {
				pEnd = 0
			}
		}
		k := ruleKey{dir, proto, r.Port, pEnd}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, CustomPortRule{Direction: dir, Proto: proto, Port: r.Port, PortEnd: pEnd})
	}
	return out, nil
}

func validateAndNormalizeSourceIPs(in []string, sourceNets []string, avail map[string]*net.IPNet) ([]string, error) {
	if len(in) > maxAllowedSourceIPs {
		return nil, badRequest("too many allowed source IPs (max %d)", maxAllowedSourceIPs)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s)
		v4 := ip.To4()
		if v4 == nil || v4.IsUnspecified() || v4.IsLoopback() || v4.IsMulticast() {
			return nil, badRequest("invalid IPv4 source filter address %q", s)
		}
		canon := v4.String()
		if len(sourceNets) == 0 {
			return nil, badRequest("choose at least one source network matching %s", canon)
		}
		inSelected := false
		for _, sn := range sourceNets {
			if sub := avail[sn]; sub != nil && sub.Contains(v4) {
				inSelected = true
				break
			}
		}
		if !inSelected {
			return nil, badRequest("source filter IP %s is not inside any selected source network", canon)
		}
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out, nil
}

func validateOptionalReservedIPv6(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return "", badRequest("invalid IPv6 address %q", s)
	}
	return ip.String(), nil
}

// configureAccessDevice updates a registered device's allowed features and source networks.
// Returns the previous state so callers can roll back if applying firewall rules fails.
func configureAccessDevice(env deviceEnv, macIn string, enabled bool, featuresIn, sourceNetsIn []string) (updated, previous AccessDevice, err error) {
	return configureAccessDeviceFull(env, macIn, accessConfigUpdate{
		Enabled:          enabled,
		Features:         featuresIn,
		SourceNetworks:   sourceNetsIn,
		PreserveAdvanced: true,
	})
}

func configureAccessDeviceFull(env deviceEnv, macIn string, req accessConfigUpdate) (updated, previous AccessDevice, err error) {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return AccessDevice{}, AccessDevice{}, err
	}
	avail := map[string]*net.IPNet{}
	for _, sn := range env.SourceNetworks() {
		_, ipn, perr := net.ParseCIDR(sn.Network)
		avail[sn.Interface] = ipn
		_ = perr
	}

	seenFeat := map[string]bool{}
	features := make([]string, 0, len(req.Features))
	for _, f := range req.Features {
		f = strings.ToLower(strings.TrimSpace(f))
		if !isKnownDeviceFeature(f) {
			return AccessDevice{}, AccessDevice{}, badRequest("unsupported device feature %q", f)
		}
		if !seenFeat[f] {
			seenFeat[f] = true
			features = append(features, f)
		}
	}

	seenNet := map[string]bool{}
	sourceNets := make([]string, 0, len(req.SourceNetworks))
	for _, n := range req.SourceNetworks {
		n = strings.TrimSpace(n)
		if _, ok := avail[n]; !isValidInterfaceName(n) || !ok {
			return AccessDevice{}, AccessDevice{}, badRequest("%s is not an available source network", n)
		}
		if !seenNet[n] {
			seenNet[n] = true
			sourceNets = append(sourceNets, n)
		}
	}

	hasRoku, hasPrivateListening := false, false
	for _, f := range features {
		if f == "roku" {
			hasRoku = true
		} else if f == "roku_private_listening" {
			hasPrivateListening = true
		}
	}
	if hasPrivateListening && !hasRoku {
		return AccessDevice{}, AccessDevice{}, badRequest("Roku remote control must be enabled alongside private listening")
	}

	var customRules []CustomPortRule
	var allowedIPs []string
	var reservedV6 string
	if !req.PreserveAdvanced {
		if customRules, err = validateAndNormalizeCustomRules(req.CustomRules); err != nil {
			return AccessDevice{}, AccessDevice{}, err
		}
		if allowedIPs, err = validateAndNormalizeSourceIPs(req.AllowedSourceIPs, sourceNets, avail); err != nil {
			return AccessDevice{}, AccessDevice{}, err
		}
		if reservedV6, err = validateOptionalReservedIPv6(req.ReservedIPv6); err != nil {
			return AccessDevice{}, AccessDevice{}, err
		}
	}

	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()
	idx := findAccessDeviceLocked(mac)
	if idx < 0 {
		return AccessDevice{}, AccessDevice{}, notFound("this device is not registered")
	}
	previous = deviceAccess.Devices[idx]
	previous.Features = append([]string(nil), previous.Features...)
	previous.SourceNetworks = append([]string(nil), previous.SourceNetworks...)
	previous.AllowedSourceIPs = append([]string(nil), previous.AllowedSourceIPs...)
	previous.CustomRules = append([]CustomPortRule(nil), previous.CustomRules...)

	if req.PreserveAdvanced {
		customRules = append([]CustomPortRule(nil), previous.CustomRules...)
		allowedIPs = append([]string(nil), previous.AllowedSourceIPs...)
		reservedV6 = previous.ReservedIPv6
	}

	if req.Enabled {
		if len(features) == 0 && len(customRules) == 0 {
			return AccessDevice{}, AccessDevice{}, badRequest("choose at least one feature or custom rule to enable")
		}
		if len(sourceNets) == 0 {
			return AccessDevice{}, AccessDevice{}, badRequest("choose at least one source network")
		}
	}

	next := previous
	next.Enabled = req.Enabled
	next.Features = features
	next.SourceNetworks = sourceNets
	next.AllowedSourceIPs = allowedIPs
	next.ReservedIPv6 = reservedV6
	next.CustomRules = customRules
	deviceAccess.Devices[idx] = next
	if err := saveDeviceAccessLocked(); err != nil {
		deviceAccess.Devices[idx] = previous
		return AccessDevice{}, AccessDevice{}, internalErr("could not save the device registry")
	}
	return next, previous, nil
}

func restoreAccessDeviceConfig(prev AccessDevice) error {
	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()
	idx := findAccessDeviceLocked(prev.MAC)
	if idx < 0 {
		return nil
	}
	deviceAccess.Devices[idx] = prev
	return saveDeviceAccessLocked()
}

// validateAccessDeviceStaticIP verifies that if macIn is registered in Device Access, a manually
// pinned static IP still sits on that device's registered isolated network.
func validateAccessDeviceStaticIP(env deviceEnv, macIn, ipStr string) error {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return err
	}
	deviceAccessMu.Lock()
	ensureDeviceAccessLoadedLocked()
	idx := findAccessDeviceLocked(mac)
	if idx < 0 {
		deviceAccessMu.Unlock()
		return nil
	}
	dev := deviceAccess.Devices[idx]
	deviceAccessMu.Unlock()

	v4 := net.ParseIP(ipStr).To4()
	if v4 == nil {
		return badRequest("IPv4 address is required for %s", dev.Interface)
	}
	n := networkByName(env.Isolated(), dev.Interface)
	if n == nil || !n.contains(v4) {
		return conflict("device is registered on %s in Device Access; choose an IP in that network or remove it there first", dev.Interface)
	}
	if n.RouterIP != nil && v4.Equal(n.RouterIP) {
		return conflict("cannot assign the router IP (%s) to a registered device", n.RouterIP)
	}
	return nil
}

// syncAccessDeviceStaticLease updates a registered device's ReservedIP when the user changes its
// static reservation on the Devices page, returning true if firewall rules need to be reapplied.
func syncAccessDeviceStaticLease(macIn, newIP string) (bool, error) {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return false, err
	}
	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()
	idx := findAccessDeviceLocked(mac)
	if idx < 0 {
		return false, nil
	}
	dev := deviceAccess.Devices[idx]
	if dev.ReservedIP == newIP && !dev.ReservationManaged {
		return false, nil
	}
	prev := dev
	dev.ReservedIP = newIP
	dev.ReservationManaged = false
	deviceAccess.Devices[idx] = dev
	if err := saveDeviceAccessLocked(); err != nil {
		deviceAccess.Devices[idx] = prev
		return false, err
	}
	return dev.Enabled, nil
}

// markAccessDeviceReservationUnmanaged marks a registered device's reservation as no longer
// owned by Device Access when its static lease is removed on the Devices page.
func markAccessDeviceReservationUnmanaged(macIn string) error {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return nil
	}
	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()
	idx := findAccessDeviceLocked(mac)
	if idx < 0 || !deviceAccess.Devices[idx].ReservationManaged {
		return nil
	}
	prev := deviceAccess.Devices[idx]
	deviceAccess.Devices[idx].ReservationManaged = false
	if err := saveDeviceAccessLocked(); err != nil {
		deviceAccess.Devices[idx] = prev
		return err
	}
	return nil
}

func getAccessDevicesSnapshot() []AccessDevice {
	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()
	out := make([]AccessDevice, len(deviceAccess.Devices))
	for i, d := range deviceAccess.Devices {
		out[i] = d
		out[i].Features = append([]string(nil), d.Features...)
		out[i].SourceNetworks = append([]string(nil), d.SourceNetworks...)
		out[i].AllowedSourceIPs = append([]string(nil), d.AllowedSourceIPs...)
		out[i].CustomRules = append([]CustomPortRule(nil), d.CustomRules...)
	}
	return out
}

// renameAccessDevice changes a device's label.
func renameAccessDevice(env deviceEnv, macIn, labelIn string) error {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return err
	}
	label, err := validateLabel(labelIn)
	if err != nil {
		return err
	}
	deviceAccessMu.Lock()
	defer deviceAccessMu.Unlock()
	ensureDeviceAccessLoadedLocked()
	if findAccessDeviceLocked(mac) < 0 {
		return notFound("this device is not registered")
	}
	env.SetLabel(mac, label)
	return nil
}

// ---------------------------------------------------------------- views

// DeviceView is a registered device as the screen shows it.
type DeviceView struct {
	MAC        string `json:"mac"`
	Label      string `json:"label"`
	Vendor     string `json:"vendor"`
	Interface  string `json:"interface"`
	ReservedIP string `json:"reserved_ip"`
	CurrentIP  string `json:"current_ip"`
	// State is "ready" (using its reserved address), "reconnect" (still using another address
	// until it reconnects) or "offline" (not seen right now).
	State            string           `json:"state"`
	Managed          bool             `json:"reservation_managed"`
	RandomizedMAC    bool             `json:"randomized_mac"`
	Enabled          bool             `json:"enabled"`
	Features         []string         `json:"features"`
	SourceNetworks   []string         `json:"source_networks"`
	AllowedSourceIPs []string         `json:"allowed_source_ips"`
	ReservedIPv6     string           `json:"reserved_ipv6,omitempty"`
	CustomRules      []CustomPortRule `json:"custom_rules"`
	Learning         bool             `json:"learning"`
}

func accessDeviceViews(env deviceEnv) []DeviceView {
	deviceAccessMu.Lock()
	ensureDeviceAccessLoadedLocked()
	devs := append([]AccessDevice(nil), deviceAccess.Devices...)
	deviceAccessMu.Unlock()

	learningSet := activeLearnMACSet()
	views := make([]DeviceView, 0, len(devs))
	for _, d := range devs {
		features := append([]string{}, d.Features...)
		sourceNets := append([]string{}, d.SourceNetworks...)
		allowedIPs := append([]string{}, d.AllowedSourceIPs...)
		customRules := append([]CustomPortRule{}, d.CustomRules...)
		v := DeviceView{
			MAC: d.MAC, Label: env.Label(d.MAC), Interface: d.Interface,
			ReservedIP: d.ReservedIP, Managed: d.ReservationManaged, State: "offline",
			RandomizedMAC: isRandomizedMAC(d.MAC), Enabled: d.Enabled,
			Features: features, SourceNetworks: sourceNets,
			AllowedSourceIPs: allowedIPs, ReservedIPv6: d.ReservedIPv6,
			CustomRules: customRules, Learning: learningSet[d.MAC],
		}
		vendor, _, _ := GetDeviceFingerprint(d.MAC)
		v.Vendor = vendor
		if v.Label == "" {
			if vendor != "" && len(d.MAC) >= 5 {
				v.Label = vendor + " " + d.MAC[len(d.MAC)-5:]
			} else if vendor != "" {
				v.Label = vendor
			} else {
				v.Label = d.MAC
			}
		}
		if ip, active := env.LiveAddress(d.MAC); ip != "" && active {
			v.CurrentIP = ip
			if ip == d.ReservedIP {
				v.State = "ready"
			} else {
				v.State = "reconnect"
			}
		}
		views = append(views, v)
	}
	return views
}

// Candidate is a device seen on an isolated network that could be registered.
type Candidate struct {
	MAC           string `json:"mac"`
	IP            string `json:"ip"`
	Hostname      string `json:"hostname"`
	Vendor        string `json:"vendor"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Interface     string `json:"interface"`
	Active        bool   `json:"active"`
	RandomizedMAC bool   `json:"randomized_mac"`
}

func accessCandidates(env deviceEnv) []Candidate {
	deviceAccessMu.Lock()
	ensureDeviceAccessLoadedLocked()
	registered := map[string]bool{}
	for _, d := range deviceAccess.Devices {
		registered[d.MAC] = true
	}
	deviceAccessMu.Unlock()

	nets := env.Isolated()
	out := []Candidate{}
	for _, c := range env.Clients() {
		mac, err := normalizeMAC(c.MAC)
		if err != nil || registered[mac] {
			continue
		}
		ip := net.ParseIP(c.IP)
		if ip == nil {
			continue
		}
		n := networkForIP(nets, ip)
		if n == nil {
			continue
		}
		out = append(out, Candidate{
			MAC: mac, IP: c.IP, Hostname: c.Hostname, Vendor: c.Vendor, Name: c.DeviceName,
			Type: c.DeviceType, Interface: n.Interface, Active: c.IsActive,
			RandomizedMAC: isRandomizedMAC(mac),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Active != out[j].Active {
			return out[i].Active
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}
