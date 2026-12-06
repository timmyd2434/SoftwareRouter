package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------------------------------------------------------------- a fake system

type fakeEnv struct {
	nets      []isolatedNetwork
	sources   []SourceNetwork
	clients   []ARPEntry
	live      map[string]string // mac -> live address (active)
	leases    []StaticLease
	saveErr   error
	saveCalls int
	labels    map[string]string
}

func mustNet(t *testing.T, cidr, router, poolStart, poolEnd string) isolatedNetwork {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	iso := isolatedNetwork{Interface: "eno1.20", Network: n, RouterIP: net.ParseIP(router).To4()}
	if poolStart != "" {
		iso.PoolStart, iso.PoolEnd = net.ParseIP(poolStart), net.ParseIP(poolEnd)
	}
	return iso
}

func newFakeEnv(t *testing.T) *fakeEnv {
	return &fakeEnv{
		nets:    []isolatedNetwork{mustNet(t, "192.168.20.0/24", "192.168.20.1", "192.168.20.2", "192.168.20.90")},
		sources: []SourceNetwork{{Interface: "br0", Network: "192.168.1.0/24"}},
		live:    map[string]string{},
		labels:  map[string]string{},
	}
}

func (f *fakeEnv) Isolated() []isolatedNetwork     { return f.nets }
func (f *fakeEnv) SourceNetworks() []SourceNetwork { return f.sources }
func (f *fakeEnv) Clients() []ARPEntry         { return f.clients }
func (f *fakeEnv) LiveAddress(mac string) (string, bool) {
	ip, ok := f.live[mac]
	return ip, ok
}
func (f *fakeEnv) StaticLeases() ([]StaticLease, error) {
	return append([]StaticLease(nil), f.leases...), nil
}
func (f *fakeEnv) SaveStaticLeases(l []StaticLease) error {
	f.saveCalls++
	if f.saveErr != nil {
		return f.saveErr
	}
	f.leases = append([]StaticLease(nil), l...)
	return nil
}
func (f *fakeEnv) Label(mac string) string    { return f.labels[mac] }
func (f *fakeEnv) SetLabel(mac, label string) { f.labels[mac] = label }

func resetDeviceAccess(t *testing.T) {
	t.Helper()
	oldPath := deviceAccessPath
	deviceAccessMu.Lock()
	oldStore, oldLoaded := deviceAccess, deviceAccessLoaded
	deviceAccessPath = filepath.Join(t.TempDir(), "device_access.json")
	deviceAccess, deviceAccessLoaded = deviceAccessStore{Devices: []AccessDevice{}}, false
	deviceAccessMu.Unlock()
	t.Cleanup(func() {
		deviceAccessMu.Lock()
		deviceAccessPath, deviceAccess, deviceAccessLoaded = oldPath, oldStore, oldLoaded
		deviceAccessMu.Unlock()
	})
}

func statusOf(err error) int {
	var ae *accessError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

const tvMAC = "aa:bb:cc:00:00:01"

// ---------------------------------------------------------------- picking an address

func TestPickReservedIP(t *testing.T) {
	_, n24, _ := net.ParseCIDR("192.168.20.0/24")
	ip := func(s string) net.IP { return net.ParseIP(s) }
	used := func(a ...string) map[string]bool {
		m := map[string]bool{}
		for _, x := range a {
			m[x] = true
		}
		return m
	}
	cases := []struct {
		name    string
		router  string
		ps, pe  string
		used    map[string]bool
		want    string
		wantErr bool
	}{
		{"lowest above the pool", "192.168.20.1", "192.168.20.2", "192.168.20.90", used(), "192.168.20.91", false},
		{"skips used addresses", "192.168.20.1", "192.168.20.2", "192.168.20.90", used("192.168.20.91", "192.168.20.92"), "192.168.20.93", false},
		{"skips the router above the pool", "192.168.20.91", "192.168.20.2", "192.168.20.90", used(), "192.168.20.92", false},
		{"pool to the top falls back below it", "192.168.20.1", "192.168.20.10", "192.168.20.254", used(), "192.168.20.2", false},
		{"no pool starts at the bottom", "192.168.20.1", "", "", used(), "192.168.20.2", false},
		{"the last usable address is allowed", "192.168.20.1", "192.168.20.2", "192.168.20.253", used(), "192.168.20.254", false},
		{"never the broadcast address", "192.168.20.1", "192.168.20.2", "192.168.20.253", used("192.168.20.254"), "", true},
		{"pool covers everything", "192.168.20.1", "192.168.20.2", "192.168.20.254", used(), "", true},
	}
	for _, c := range cases {
		got, err := pickReservedIP(n24, ip(c.router), ip(c.ps), ip(c.pe), c.used)
		if c.wantErr {
			if err == nil {
				t.Errorf("%s: expected an error, got %v", c.name, got)
			}
			continue
		}
		if err != nil || got.String() != c.want {
			t.Errorf("%s: got %v %v, want %s", c.name, got, err, c.want)
		}
	}

	// Small and unsupported networks.
	_, n30, _ := net.ParseCIDR("10.0.0.0/30")
	if got, err := pickReservedIP(n30, ip("10.0.0.1"), nil, nil, used()); err != nil || got.String() != "10.0.0.2" {
		t.Errorf("/30: got %v %v", got, err)
	}
	if _, err := pickReservedIP(n30, ip("10.0.0.1"), nil, nil, used("10.0.0.2")); err == nil {
		t.Error("/30 with every address used must fail")
	}
	for _, cidr := range []string{"10.0.0.0/31", "10.0.0.1/32", "fd00::/64"} {
		_, n, _ := net.ParseCIDR(cidr)
		if _, err := pickReservedIP(n, nil, nil, nil, used()); err == nil {
			t.Errorf("%s must be rejected", cidr)
		}
	}
}

// ---------------------------------------------------------------- validation

func TestNormalizeMAC(t *testing.T) {
	for in, want := range map[string]string{
		"AA:BB:CC:00:00:01":   "aa:bb:cc:00:00:01",
		" aa-bb-cc-00-00-01 ": "aa:bb:cc:00:00:01",
	} {
		if got, err := normalizeMAC(in); err != nil || got != want {
			t.Errorf("normalizeMAC(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "aa:bb:cc", "zz:bb:cc:00:00:01", "01:00:5e:00:00:fb", "00:00:00:00:00:00", "aa:bb:cc:00:00:01:02", "aabbcc000001"} {
		if _, err := normalizeMAC(bad); err == nil || statusOf(err) != 400 {
			t.Errorf("normalizeMAC(%q) should be a 400, got %v", bad, err)
		}
	}
}

func TestValidateLabelAndHostnames(t *testing.T) {
	if got, err := validateLabel("  Living room TV  "); err != nil || got != "Living room TV" {
		t.Errorf("label = %q %v", got, err)
	}
	for _, bad := range []string{"", "   ", "tab\there", "new\nline", strings.Repeat("x", 65)} {
		if _, err := validateLabel(bad); err == nil {
			t.Errorf("label %q must be rejected", bad)
		}
	}
	for label, want := range map[string]string{
		"Living Room TV":        "living-room-tv",
		"  --Roku (65\")--  ":   "roku-65",
		"!!!":                   "device-000001",
		"Ünïcode TV":            "n-code-tv",
		strings.Repeat("a", 80): strings.Repeat("a", 40),
	} {
		if got := deviceHostname(label, tvMAC); got != want {
			t.Errorf("deviceHostname(%q) = %q, want %q", label, got, want)
		}
	}
	leases := []StaticLease{{Hostname: "tv"}, {Hostname: "TV-2"}}
	if got := uniqueHostname("tv", leases); got != "tv-3" {
		t.Errorf("uniqueHostname = %q", got)
	}
	if got := uniqueHostname("kitchen", leases); got != "kitchen" {
		t.Errorf("uniqueHostname = %q", got)
	}
}

// ---------------------------------------------------------------- registering

func seen(env *fakeEnv, mac, ip string) {
	env.clients = append(env.clients, ARPEntry{MAC: mac, IP: ip, IsActive: true})
	env.live[mac] = ip
}

func TestRegisterCreatesTheReservationAndLabel(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")

	dev, err := registerAccessDevice(env, registerRequest{MAC: "AA:BB:CC:00:00:01", Label: "Living room TV"})
	if err != nil {
		t.Fatal(err)
	}
	if dev.MAC != tvMAC || dev.Interface != "eno1.20" || dev.ReservedIP != "192.168.20.45" || !dev.ReservationManaged {
		t.Errorf("unexpected device: %+v", dev)
	}
	if len(env.leases) != 1 || env.leases[0].MAC != tvMAC || env.leases[0].IP != "192.168.20.45" || env.leases[0].Hostname != "living-room-tv" {
		t.Errorf("reservation not created as expected: %+v", env.leases)
	}
	if env.labels[tvMAC] != "Living room TV" {
		t.Errorf("label not stored: %v", env.labels)
	}
	// The registry survives a restart.
	deviceAccessMu.Lock()
	deviceAccess, deviceAccessLoaded = deviceAccessStore{Devices: []AccessDevice{}}, false
	deviceAccessMu.Unlock()
	if views := accessDeviceViews(env); len(views) != 1 || views[0].MAC != tvMAC {
		t.Errorf("registry lost after a reload: %+v", views)
	}
	if fi, err := os.Stat(deviceAccessPath); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("registry file should be 0600: %v %v", fi, err)
	}
}

func TestRegisterRejectsBadInputAndDuplicates(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")

	cases := []struct {
		name string
		req  registerRequest
		want int
	}{
		{"bad MAC", registerRequest{MAC: "nope", Label: "x"}, 400},
		{"no label", registerRequest{MAC: tvMAC}, 400},
		{"unknown network", registerRequest{MAC: tvMAC, Label: "x", Interface: "eth9"}, 400},
		{"never seen, no network given", registerRequest{MAC: "aa:bb:cc:00:00:02", Label: "x"}, 400},
	}
	for _, c := range cases {
		if _, err := registerAccessDevice(env, c.req); statusOf(err) != c.want {
			t.Errorf("%s: got %v, want status %d", c.name, err, c.want)
		}
	}
	if len(env.leases) != 0 || env.saveCalls != 0 {
		t.Error("rejected requests must not touch the reservations")
	}

	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"}); err != nil {
		t.Fatal(err)
	}
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV again"}); statusOf(err) != 409 {
		t.Errorf("a second registration must be a 409, got %v", err)
	}

	noNets := newFakeEnv(t)
	noNets.nets = nil
	if _, err := registerAccessDevice(noNets, registerRequest{MAC: "aa:bb:cc:00:00:09", Label: "x", Interface: "eno1.20"}); statusOf(err) != 400 {
		t.Errorf("with no isolated network the request must be a 400, got %v", err)
	}
}

func TestRegisterAvoidsAddressesInUse(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	// When no live address can be adopted (offline device), pickReservedIP picks above the pool and skips used IPs.
	env.clients = append(env.clients, ARPEntry{MAC: "de:ad:be:ef:00:01", IP: "192.168.20.91", IsActive: true}) // already used
	env.leases = []StaticLease{{MAC: "de:ad:be:ef:00:02", IP: "192.168.20.92", Hostname: "tv"}}

	dev, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV", Interface: "eno1.20"})
	if err != nil {
		t.Fatal(err)
	}
	if dev.ReservedIP != "192.168.20.93" {
		t.Errorf("expected .93 (91 is in use, 92 is reserved), got %s", dev.ReservedIP)
	}
	if env.leases[len(env.leases)-1].Hostname != "tv-2" {
		t.Errorf("the hostname must not collide with an existing reservation: %+v", env.leases)
	}

	second, err := registerAccessDevice(env, registerRequest{MAC: "aa:bb:cc:00:00:03", Label: "Other", Interface: "eno1.20"})
	if err != nil || second.ReservedIP != "192.168.20.94" {
		t.Errorf("second device: %+v %v", second, err)
	}
}

func TestRegisterAnOfflineDeviceByChoosingTheNetwork(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	dev, err := registerAccessDevice(env, registerRequest{MAC: "aa:bb:cc:00:00:04", Label: "Garage TV", Interface: "eno1.20"})
	if err != nil || dev.ReservedIP != "192.168.20.91" {
		t.Fatalf("%+v %v", dev, err)
	}
}

func TestExistingHandMadeReservationIsReusedAndNeverDeleted(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")
	env.leases = []StaticLease{{MAC: "AA:BB:CC:00:00:01", IP: "192.168.20.150", Hostname: "mine"}} // typed by hand, upper case

	dev, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"})
	if err != nil {
		t.Fatal(err)
	}
	if dev.ReservedIP != "192.168.20.150" || dev.ReservationManaged {
		t.Errorf("must reuse the user's reservation and not own it: %+v", dev)
	}
	if env.saveCalls != 0 {
		t.Error("reusing a reservation must not rewrite the DHCP config")
	}
	if _, err := removeAccessDevice(env, tvMAC); err != nil {
		t.Fatal(err)
	}
	if len(env.leases) != 1 || env.leases[0].Hostname != "mine" {
		t.Errorf("the user's own reservation must survive removal: %+v", env.leases)
	}
}

func TestReservationOnAnotherNetworkIsAConflict(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")
	env.leases = []StaticLease{{MAC: tvMAC, IP: "192.168.1.50", Hostname: "elsewhere"}}
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"}); statusOf(err) != 409 {
		t.Errorf("expected a conflict, got %v", err)
	}
}

// ---------------------------------------------------------------- removing and renaming

func TestRemoveDeletesOnlyTheReservationItCreated(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")
	env.leases = []StaticLease{{MAC: "de:ad:be:ef:00:02", IP: "192.168.20.100", Hostname: "other"}}
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"}); err != nil {
		t.Fatal(err)
	}
	if len(env.leases) != 2 {
		t.Fatalf("expected two reservations, got %+v", env.leases)
	}
	if _, err := removeAccessDevice(env, tvMAC); err != nil {
		t.Fatal(err)
	}
	if len(env.leases) != 1 || env.leases[0].Hostname != "other" {
		t.Errorf("only the device's own reservation may be removed: %+v", env.leases)
	}
	if v := accessDeviceViews(env); len(v) != 0 {
		t.Errorf("device still registered: %+v", v)
	}
	if _, err := removeAccessDevice(env, tvMAC); statusOf(err) != 404 {
		t.Errorf("removing twice must be a 404, got %v", err)
	}
}

func TestRemoveLeavesAReservationTheUserChangedSinceRegistering(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"}); err != nil {
		t.Fatal(err)
	}
	env.leases[0].IP = "192.168.20.200" // the user edited it on the DHCP page
	if _, err := removeAccessDevice(env, tvMAC); err != nil {
		t.Fatal(err)
	}
	if len(env.leases) != 1 || env.leases[0].IP != "192.168.20.200" {
		t.Errorf("an edited reservation must be left alone: %+v", env.leases)
	}
}

func TestRenameAndUnknownDevices(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")
	if err := renameAccessDevice(env, tvMAC, "x"); statusOf(err) != 404 {
		t.Errorf("renaming an unknown device must be a 404, got %v", err)
	}
	registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"})
	if err := renameAccessDevice(env, tvMAC, "Bedroom TV"); err != nil || env.labels[tvMAC] != "Bedroom TV" {
		t.Errorf("rename failed: %v %v", err, env.labels)
	}
	if err := renameAccessDevice(env, tvMAC, ""); statusOf(err) != 400 {
		t.Errorf("an empty label must be a 400, got %v", err)
	}
}

// ---------------------------------------------------------------- failures roll back

func TestFailedReservationLeavesNoRegistryEntry(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")
	env.saveErr = errors.New("dnsmasq refused the config")
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"}); statusOf(err) != 500 {
		t.Errorf("expected a 500, got %v", err)
	}
	if v := accessDeviceViews(env); len(v) != 0 {
		t.Errorf("a failed reservation must not leave a registered device: %+v", v)
	}
	if env.labels[tvMAC] != "" {
		t.Error("the label must not be stored when registration fails")
	}
}

func TestRegistrySaveFailureUndoesTheReservation(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.45")
	env.leases = []StaticLease{{MAC: "de:ad:be:ef:00:02", IP: "192.168.20.100", Hostname: "other"}}
	deviceAccessPath = "/dev/null/device_access.json" // cannot be written
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"}); statusOf(err) != 500 {
		t.Fatalf("expected a 500, got %v", err)
	}
	if len(env.leases) != 1 || env.leases[0].Hostname != "other" {
		t.Errorf("the reservation made for the failed registration must be undone: %+v", env.leases)
	}
	if v := accessDeviceViews(env); len(v) != 0 {
		t.Errorf("registry must be unchanged: %+v", v)
	}
}

func TestDeviceLimit(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	env.nets = []isolatedNetwork{mustNet(t, "10.20.0.0/16", "10.20.0.1", "10.20.0.2", "10.20.0.90")}
	for i := 0; i < maxAccessDevices; i++ {
		mac := net.HardwareAddr{0xaa, 0xbb, 0, 0, byte(i >> 8), byte(i)}.String()
		if _, err := registerAccessDevice(env, registerRequest{MAC: mac, Label: "d", Interface: "eno1.20"}); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}
	if _, err := registerAccessDevice(env, registerRequest{MAC: "aa:bb:00:01:00:00", Label: "one too many", Interface: "eno1.20"}); statusOf(err) != 400 {
		t.Errorf("the limit must be enforced, got %v", err)
	}
}

// ---------------------------------------------------------------- what the screen shows

func TestViewsShowReadyReconnectAndOffline(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, "aa:bb:cc:00:00:11", "192.168.20.40")
	if _, err := registerAccessDevice(env, registerRequest{MAC: "aa:bb:cc:00:00:11", Label: "Device A"}); err != nil {
		t.Fatal(err)
	}
	// Register Device B while offline (gets .91), then simulate it still using .55 on the wire.
	if _, err := registerAccessDevice(env, registerRequest{MAC: "aa:bb:cc:00:00:12", Label: "Device B", Interface: "eno1.20"}); err != nil {
		t.Fatal(err)
	}
	if _, err := registerAccessDevice(env, registerRequest{MAC: "aa:bb:cc:00:00:13", Label: "Device C", Interface: "eno1.20"}); err != nil {
		t.Fatal(err)
	}
	env.live["aa:bb:cc:00:00:11"] = "192.168.20.40" // already on its reserved address
	env.live["aa:bb:cc:00:00:12"] = "192.168.20.55" // still on a different address than .91
	delete(env.live, "aa:bb:cc:00:00:13")           // not seen right now

	states := map[string]string{}
	for _, v := range accessDeviceViews(env) {
		states[v.MAC] = v.State
	}
	want := map[string]string{"aa:bb:cc:00:00:11": "ready", "aa:bb:cc:00:00:12": "reconnect", "aa:bb:cc:00:00:13": "offline"}
	for mac, w := range want {
		if states[mac] != w {
			t.Errorf("%s: state %q, want %q", mac, states[mac], w)
		}
	}
}

func TestCandidatesAreIsolatedUnregisteredAndSorted(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	env.clients = []ARPEntry{
		{MAC: "AA:BB:CC:00:00:21", IP: "192.168.20.40", IsActive: false},
		{MAC: "aa:bb:cc:00:00:22", IP: "192.168.20.41", IsActive: true},
		{MAC: "aa:bb:cc:00:00:23", IP: "192.168.1.29", IsActive: true},  // the phones' network: not isolated
		{MAC: "aa:bb:cc:00:00:24", IP: "192.168.20.42", IsActive: true}, // already registered below
		{MAC: "not a mac", IP: "192.168.20.43", IsActive: true},
	}
	env.live["aa:bb:cc:00:00:24"] = "192.168.20.42"
	registerAccessDevice(env, registerRequest{MAC: "aa:bb:cc:00:00:24", Label: "Registered"})

	got := accessCandidates(env)
	if len(got) != 2 || got[0].MAC != "aa:bb:cc:00:00:22" || got[1].MAC != "aa:bb:cc:00:00:21" {
		t.Errorf("candidates = %+v", got)
	}
	if got[0].Interface != "eno1.20" {
		t.Errorf("interface = %q", got[0].Interface)
	}
}

// ---------------------------------------------------------------- HTTP edge

func TestDeviceAccessHandlersRejectBadBodies(t *testing.T) {
	resetDeviceAccess(t)
	for _, body := range []string{"nope", "", "[]"} {
		rec := httptest.NewRecorder()
		createDeviceAccess(rec, httptest.NewRequest(http.MethodPost, "/api/device-access", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("create with body %q: HTTP %d, want 400", body, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	writeAccessError(rec, notFound("gone"))
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), "gone") {
		t.Errorf("writeAccessError mapped to %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	writeAccessError(rec, errors.New("secret internal detail"))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "secret") {
		t.Errorf("internal errors must not leak details: %d %q", rec.Code, rec.Body.String())
	}
}

func TestAccessDeviceViewsHandlesShortMACWithoutPanic(t *testing.T) {
	resetDeviceAccess(t)
	deviceAccessMu.Lock()
	deviceAccess.Devices = []AccessDevice{{MAC: "aa", Interface: "eno1.20", ReservedIP: "192.168.20.91"}}
	deviceAccessLoaded = true
	deviceAccessMu.Unlock()

	views := accessDeviceViews(newFakeEnv(t))
	if len(views) != 1 || views[0].Label == "" {
		t.Fatalf("unexpected views: %+v", views)
	}
}

// ---------------------------------------------------------------- keeping the address a device already uses

func TestRegisterKeepsAnAddressTheDeviceAlreadyUsesAboveThePool(t *testing.T) {
	// The real-world case: the device sits on .91 (above the pool, left over from an earlier reservation).
	// Re-registering it must keep .91 and not move it to .92.
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.91")
	dev, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"})
	if err != nil {
		t.Fatal(err)
	}
	if dev.ReservedIP != "192.168.20.91" || !dev.ReservationManaged {
		t.Errorf("must keep the device's own address and still own the reservation: %+v", dev)
	}
	if len(env.leases) != 1 || env.leases[0].IP != "192.168.20.91" {
		t.Errorf("reservation: %+v", env.leases)
	}
	if v := accessDeviceViews(env); len(v) != 1 || v[0].State != "ready" {
		t.Errorf("a device already on its fixed address is ready at once: %+v", v)
	}

	// Remove and register again: the same address, every time.
	if _, err := removeAccessDevice(env, tvMAC); err != nil {
		t.Fatal(err)
	}
	if len(env.leases) != 0 {
		t.Fatalf("reservation not released: %+v", env.leases)
	}
	again, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"})
	if err != nil || again.ReservedIP != "192.168.20.91" {
		t.Errorf("second registration: %+v %v", again, err)
	}
}

func TestRegisterKeepsAnAddressTheDeviceAlreadyUsesInThePool(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.24") // a dynamic lease inside .2-.90
	dev, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "Livingroom TV"})
	if err != nil || dev.ReservedIP != "192.168.20.24" || !dev.ReservationManaged {
		t.Errorf("live unclaimed pool address must be adopted immediately, got %+v %v", dev, err)
	}
	if v := accessDeviceViews(env); len(v) != 1 || v[0].State != "ready" {
		t.Errorf("adopted device should be ready immediately: %+v", v)
	}
}

func TestAdoptionRefusesAnythingUnsafe(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeEnv)
		want  string // the address the device must end up with
	}{
		{"reserved for another device", func(e *fakeEnv) {
			e.leases = []StaticLease{{MAC: "de:ad:be:ef:00:01", IP: "192.168.20.91", Hostname: "other"}}
		}, "192.168.20.92"},
		{"held by another device in the ARP table", func(e *fakeEnv) {
			e.clients = append(e.clients, ARPEntry{MAC: "de:ad:be:ef:00:02", IP: "192.168.20.91", IsActive: true})
		}, "192.168.20.92"},
		{"the router's own address above the pool", func(e *fakeEnv) {
			e.nets[0].RouterIP = net.ParseIP("192.168.20.91").To4()
		}, "192.168.20.92"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resetDeviceAccess(t)
			env := newFakeEnv(t)
			seen(env, tvMAC, "192.168.20.91")
			c.setup(env)
			dev, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"})
			if err != nil || dev.ReservedIP != c.want {
				t.Errorf("got %+v %v, want %s", dev, err, c.want)
			}
		})
	}

	t.Run("only a stale lease, not a live address", func(t *testing.T) {
		resetDeviceAccess(t)
		env := newFakeEnv(t)
		env.clients = []ARPEntry{{MAC: tvMAC, IP: "192.168.20.91", IsActive: false}}
		dev, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV", Interface: "eno1.20"})
		if err != nil || dev.ReservedIP != "192.168.20.92" {
			t.Errorf("an address that is not live must not be adopted (and .91 is held by its own lease entry): %+v %v", dev, err)
		}
	})

	t.Run("outside the network", func(t *testing.T) {
		resetDeviceAccess(t)
		env := newFakeEnv(t)
		env.live[tvMAC] = "10.9.9.9"
		env.clients = []ARPEntry{{MAC: tvMAC, IP: "192.168.20.45", IsActive: true}}
		dev, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "TV"})
		if err != nil || dev.ReservedIP != "192.168.20.91" {
			t.Errorf("an address outside the network must not be adopted: %+v %v", dev, err)
		}
	})
}

func TestIsRandomizedMAC(t *testing.T) {
	if !isRandomizedMAC("02:11:22:33:44:55") || !isRandomizedMAC("da:a1:19:00:00:01") {
		t.Error("locally administered unicast MACs must be detected as randomized")
	}
	if isRandomizedMAC("b8:27:eb:00:00:01") || isRandomizedMAC("00:11:22:33:44:55") {
		t.Error("globally unique unicast MACs (bit 1 == 0) must not be flagged as randomized")
	}
	if isRandomizedMAC("03:11:22:33:44:55") {
		t.Error("multicast MACs must not be flagged as randomized")
	}
}

func TestConfigureAccessDeviceValidationAndRollback(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.91")
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "Roku TV"}); err != nil {
		t.Fatal(err)
	}

	// Default registration has access off and no source networks.
	if views := accessDeviceViews(env); views[0].Enabled || len(views[0].SourceNetworks) != 0 {
		t.Fatalf("new device must start disabled with no source networks: %+v", views[0])
	}

	// Reject unsupported features, unavailable source networks, and missing feature/network when enabled.
	if _, _, err := configureAccessDevice(env, tvMAC, true, []string{"alexa"}, []string{"br0"}); statusOf(err) != 400 {
		t.Errorf("expected 400 for unsupported feature, got %v", err)
	}
	if _, _, err := configureAccessDevice(env, tvMAC, true, []string{"roku"}, []string{"eth0"}); statusOf(err) != 400 {
		t.Errorf("expected 400 for unavailable/WAN source network, got %v", err)
	}
	if _, _, err := configureAccessDevice(env, tvMAC, true, []string{"roku"}, nil); statusOf(err) != 400 {
		t.Errorf("expected 400 when enabling without source networks, got %v", err)
	}
	if _, _, err := configureAccessDevice(env, tvMAC, true, nil, []string{"br0"}); statusOf(err) != 400 {
		t.Errorf("expected 400 when enabling without features, got %v", err)
	}
	if _, _, err := configureAccessDevice(env, tvMAC, true, []string{"roku_private_listening"}, []string{"br0"}); statusOf(err) != 400 {
		t.Errorf("expected 400 when enabling private listening without roku remote control, got %v", err)
	}

	// Enable Roku from br0.
	updated, prev, err := configureAccessDevice(env, tvMAC, true, []string{"roku", "roku"}, []string{"br0", "br0"})
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Enabled || len(updated.Features) != 1 || updated.Features[0] != "roku" ||
		len(updated.SourceNetworks) != 1 || updated.SourceNetworks[0] != "br0" {
		t.Fatalf("unexpected updated device: %+v", updated)
	}
	if prev.Enabled {
		t.Fatalf("previous state should have Enabled=false: %+v", prev)
	}

	// Roll back to previous state.
	if err := restoreAccessDeviceConfig(prev); err != nil {
		t.Fatal(err)
	}
	if views := accessDeviceViews(env); views[0].Enabled || len(views[0].SourceNetworks) != 0 {
		t.Fatalf("expected rolled-back disabled state, got %+v", views[0])
	}

	if updated, _, err := configureAccessDevice(env, tvMAC, true, []string{"roku", "roku_private_listening"}, []string{"br0"}); err != nil || len(updated.Features) != 2 {
		t.Errorf("expected roku + roku_private_listening to be accepted: %+v %v", updated, err)
	}
}

func TestSyncAccessDeviceStaticLease(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "Livingroom TV", Interface: "eno1.20"}); err != nil {
		t.Fatal(err)
	}
	if err := validateAccessDeviceStaticIP(env, tvMAC, "192.168.1.24"); statusOf(err) != 409 {
		t.Errorf("expected 409 for IP on wrong subnet, got %v", err)
	}
	if err := validateAccessDeviceStaticIP(env, tvMAC, "192.168.20.24"); err != nil {
		t.Errorf("valid subnet IP should be allowed: %v", err)
	}
	reapply, err := syncAccessDeviceStaticLease(strings.ToUpper(tvMAC), "192.168.20.24")
	if err != nil || reapply {
		t.Fatalf("unexpected sync result: reapply=%v err=%v", reapply, err)
	}
	snap := getAccessDevicesSnapshot()
	if snap[0].ReservedIP != "192.168.20.24" || snap[0].ReservationManaged {
		t.Fatalf("expected synced IP .24 and unmanaged flag, got %+v", snap[0])
	}
	if _, _, err := configureAccessDevice(env, tvMAC, true, []string{"roku"}, []string{"br0"}); err != nil {
		t.Fatal(err)
	}
	reapply, err = syncAccessDeviceStaticLease(tvMAC, "192.168.20.25")
	if err != nil || !reapply {
		t.Fatalf("enabled device IP change should request firewall reapply: reapply=%v err=%v", reapply, err)
	}
	if err := markAccessDeviceReservationUnmanaged(tvMAC); err != nil {
		t.Fatal(err)
	}
}

func TestCustomRulesSourceIPFilterAndReservedIPv6Validation(t *testing.T) {
	resetDeviceAccess(t)
	env := newFakeEnv(t)
	seen(env, tvMAC, "192.168.20.24")
	if _, err := registerAccessDevice(env, registerRequest{MAC: tvMAC, Label: "Matter / HA Device"}); err != nil {
		t.Fatal(err)
	}

	// Reject out-of-range span, >8 rules, source IP outside br0, and invalid IPv6.
	if _, _, err := configureAccessDeviceFull(env, tvMAC, accessConfigUpdate{
		Enabled:        true,
		SourceNetworks: []string{"br0"},
		CustomRules:    []CustomPortRule{{Direction: "source_to_device", Proto: "tcp", Port: 1000, PortEnd: 3000}},
	}); statusOf(err) != 400 {
		t.Errorf("expected 400 for >1000 port span, got %v", err)
	}
	if _, _, err := configureAccessDeviceFull(env, tvMAC, accessConfigUpdate{
		Enabled:          true,
		Features:         []string{"matter"},
		SourceNetworks:   []string{"br0"},
		AllowedSourceIPs: []string{"10.99.0.5"}, // not inside br0 192.168.1.0/24
	}); statusOf(err) != 400 {
		t.Errorf("expected 400 for allowed_source_ip outside selected subnet, got %v", err)
	}
	if _, _, err := configureAccessDeviceFull(env, tvMAC, accessConfigUpdate{
		Enabled:        true,
		Features:       []string{"matter"},
		SourceNetworks: []string{"br0"},
		ReservedIPv6:   "192.168.20.24",
	}); statusOf(err) != 400 {
		t.Errorf("expected 400 for IPv4 passed as reserved_ipv6, got %v", err)
	}

	// Custom-rule-only device (no preset) with Home Assistant source IP filter + valid IPv6 succeeds.
	updated, _, err := configureAccessDeviceFull(env, tvMAC, accessConfigUpdate{
		Enabled:          true,
		SourceNetworks:   []string{"br0"},
		AllowedSourceIPs: []string{"192.168.1.50", "192.168.1.50"},
		ReservedIPv6:     "fd00:20::24",
		CustomRules: []CustomPortRule{
			{Direction: "source_to_device", Proto: "tcp", Port: 6668},
			{Direction: "device_to_source", Proto: "udp", Port: 6666, PortEnd: 6667},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.CustomRules) != 2 || len(updated.AllowedSourceIPs) != 1 || updated.ReservedIPv6 != "fd00:20::24" {
		t.Fatalf("unexpected updated M5 config: %+v", updated)
	}
}
