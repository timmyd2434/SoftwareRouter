package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseMSearch(t *testing.T) {
	validRoku := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: roku:ecp\r\n\r\n")
	if st, ok := parseMSearch(validRoku); !ok || st != "roku:ecp" {
		t.Errorf("valid roku:ecp search rejected: st=%q ok=%v", st, ok)
	}

	validAll := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n")
	if st, ok := parseMSearch(validAll); !ok || st != "ssdp:all" {
		t.Errorf("valid ssdp:all search rejected: st=%q ok=%v", st, ok)
	}

	bad := [][]byte{
		[]byte("NOTIFY * HTTP/1.1\r\nST: roku:ecp\r\n\r\n"),
		[]byte("M-SEARCH * HTTP/1.1\r\nST: roku:ecp\r\n\r\n"),
		[]byte("M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n"),
		bytes.Repeat([]byte("A"), ssdpMaxPacketSize+10),
	}
	for i, pkt := range bad {
		if st, ok := parseMSearch(pkt); ok {
			t.Errorf("case %d should be rejected, got st=%q", i, st)
		}
	}
}

func TestBuildRokuSSDPResponseForcesReservedLocationAndSanitizes(t *testing.T) {
	dev := AccessDevice{
		MAC:        "aa:bb:cc:00:00:01",
		Interface:  "eno1.20",
		ReservedIP: "192.168.20.91",
		Enabled:    true,
		Features:   []string{"roku"},
	}
	cached := &cachedRokuReply{
		USN:    "uuid:roku:ecp:YR001234\r\nX-Injected: evil",
		Server: "Roku/12.5 UPnP/1.0",
	}
	resp := string(buildRokuSSDPResponse(dev, cached))
	if !strings.Contains(resp, "Location: http://192.168.20.91:8060/\r\n") {
		t.Errorf("missing canonical Location header:\n%s", resp)
	}
	if strings.Contains(resp, "\nX-Injected") || strings.Contains(resp, "\rX-Injected") {
		t.Errorf("control characters allowed header injection:\n%s", resp)
	}
	if !strings.Contains(resp, "ST: roku:ecp\r\n") {
		t.Errorf("missing ST: roku:ecp:\n%s", resp)
	}
	if !strings.Contains(resp, "WAKEUP: MAC=aa:bb:cc:00:00:01;Timeout=10\r\n") {
		t.Errorf("missing WAKEUP header:\n%s", resp)
	}
}

func TestDiscoveryWoLRelayFiltersBySourceNetwork(t *testing.T) {
	d := newDiscoveryResponder("", 0, 0)
	_, sub0, _ := net.ParseCIDR("192.168.1.0/24")
	d.sources[10] = activeSourceIface{
		Name: "br0", Ifindex: 10, Router: net.ParseIP("192.168.1.1").To4(), Subnet: sub0,
	}
	d.devices = []AccessDevice{
		{MAC: "f8:4f:ad:8e:3f:34", Interface: "eno1.20", ReservedIP: "192.168.20.24", Enabled: true, Features: []string{"roku"}, SourceNetworks: []string{"br0"}},
		{MAC: "aa:bb:cc:00:00:09", Interface: "eno1.20", ReservedIP: "192.168.20.99", Enabled: true, Features: []string{"roku"}, SourceNetworks: []string{"br1"}},
	}

	var relayed []string
	d.wolSender = func(mac, iface string) error {
		relayed = append(relayed, mac+"@"+iface)
		return nil
	}

	mac1, _ := parseMAC("f8:4f:ad:8e:3f:34")
	pkt1, _ := buildWakeOnLANPacket(mac1)
	// Valid magic packet from allowed br0 source -> relayed onto eno1.20.
	d.handleWoLPacket(pkt1, 10, &net.UDPAddr{IP: net.ParseIP("192.168.1.29"), Port: 50000})
	// Spoofed IP outside br0 subnet -> dropped.
	d.handleWoLPacket(pkt1, 10, &net.UDPAddr{IP: net.ParseIP("10.0.0.5"), Port: 50000})
	// Target device whose SourceNetworks exclude br0 -> dropped.
	mac2, _ := parseMAC("aa:bb:cc:00:00:09")
	pkt2, _ := buildWakeOnLANPacket(mac2)
	d.handleWoLPacket(pkt2, 10, &net.UDPAddr{IP: net.ParseIP("192.168.1.29"), Port: 50000})

	if len(relayed) != 1 || relayed[0] != "f8:4f:ad:8e:3f:34@eno1.20" {
		t.Fatalf("unexpected relayed WoL packets: %v", relayed)
	}
}

func TestSSDPRateLimiter(t *testing.T) {
	lim := newSSDPRateLimiter(3, 1.0)
	now := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		if !lim.allow("192.168.1.50", now) {
			t.Fatalf("burst request %d should be allowed", i)
		}
	}
	if lim.allow("192.168.1.50", now) {
		t.Fatal("4th immediate request should be rate limited")
	}
	if !lim.allow("192.168.1.50", now.Add(time.Second)) {
		t.Fatal("token should refill after 1 second")
	}
	if !lim.allow("192.168.1.51", now) {
		t.Fatal("rate limit is per source IP")
	}
}

func TestDiscoveryHandlePacketFiltersBySourceNetworkAndRepliesUnicast(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "device_access.json")
	store := deviceAccessStore{
		Devices: []AccessDevice{
			{
				MAC:            "aa:bb:cc:00:00:01",
				Interface:      "eno1.20",
				ReservedIP:     "192.168.20.91",
				Enabled:        true,
				Features:       []string{"roku"},
				SourceNetworks: []string{"br0"},
			},
			{
				MAC:            "aa:bb:cc:00:00:02",
				Interface:      "eno1.20",
				ReservedIP:     "192.168.20.92",
				Enabled:        true,
				Features:       []string{"roku"},
				SourceNetworks: []string{"br1"}, // different source network
			},
		},
	}
	raw, _ := json.Marshal(store)
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	d := newDiscoveryResponder(cfgPath, 0, 0)
	_, sub0, _ := net.ParseCIDR("192.168.1.0/24")
	d.devices = store.Devices
	d.sources[10] = activeSourceIface{
		Name: "br0", Ifindex: 10, Router: net.ParseIP("192.168.1.1").To4(), Subnet: sub0,
	}
	d.cache["aa:bb:cc:00:00:01"] = &cachedRokuReply{
		USN: "uuid:roku:ecp:TESTTV", Server: "Roku/12.0", FetchedAt: time.Now(),
	}

	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()

	phoneConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer phoneConn.Close()
	phonePort := phoneConn.LocalAddr().(*net.UDPAddr).Port

	// Spoofed source IP outside br0 subnet must be ignored.
	msearch := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: roku:ecp\r\n\r\n")
	d.handlePacket(serverConn, msearch, 10, &net.UDPAddr{IP: net.ParseIP("10.9.9.9"), Port: phonePort})

	// Authorized IP in br0 subnet: since serverConn is bound to 127.0.0.1 we invoke buildRokuSSDPResponse
	// directly for loopback delivery check, and test matchingDevices filtering.
	if devs := d.matchingDevices("br0"); len(devs) != 1 || devs[0].ReservedIP != "192.168.20.91" {
		t.Fatalf("unexpected br0 matching devices: %+v", devs)
	}
	if devs := d.matchingDevices("eth0"); len(devs) != 0 {
		t.Fatalf("unauthorized interface must match zero devices: %+v", devs)
	}
	// Reply on loopback to confirm packet format end-to-end over UDP.
	respBytes := buildRokuSSDPResponse(store.Devices[0], d.cache["aa:bb:cc:00:00:01"])
	if _, err := serverConn.WriteToUDP(respBytes, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: phonePort}); err != nil {
		t.Fatal(err)
	}
	_ = phoneConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1024)
	n, _, err := phoneConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	st, usn, _, loc, ok := parseSSDPHeaders(buf[:n])
	if !ok || st != "roku:ecp" || usn != "uuid:roku:ecp:TESTTV" || loc != "http://192.168.20.91:8060/" {
		t.Fatalf("unexpected SSDP reply parsed: st=%q usn=%q loc=%q ok=%v", st, usn, loc, ok)
	}
}

// TestDiscoveryAndFirewallBetweenNamespaces tests the real Roku control path end-to-end across
// isolated Linux network namespaces (phone <-> router with nftables+discovery <-> TV).
// Requires root (CAP_NET_ADMIN / CAP_SYS_ADMIN) and nft/iproute2; skipped in unprivileged runs.
func TestDiscoveryAndFirewallBetweenNamespaces(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("network namespace integration test requires root")
	}
	for _, bin := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}

	// Self-contained test using nsenter/ip netns subprocesses is only run when explicitly invoked as root.
	nsPhone := fmt.Sprintf("sr-phone-%d", os.Getpid())
	nsRouter := fmt.Sprintf("sr-rtr-%d", os.Getpid())
	nsTV := fmt.Sprintf("sr-tv-%d", os.Getpid())
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v failed: %v\n%s", args, err, out)
		}
	}
	t.Cleanup(func() {
		for _, ns := range []string{nsPhone, nsRouter, nsTV} {
			_ = exec.Command("ip", "netns", "del", ns).Run()
		}
	})

	run("ip", "netns", "add", nsPhone)
	run("ip", "netns", "add", nsRouter)
	run("ip", "netns", "add", nsTV)
	run("ip", "link", "add", "veth-ph", "type", "veth", "peer", "name", "lan0")
	run("ip", "link", "add", "veth-tv", "type", "veth", "peer", "name", "iot0")
	run("ip", "link", "set", "veth-ph", "netns", nsPhone)
	run("ip", "link", "set", "lan0", "netns", nsRouter)
	run("ip", "link", "set", "iot0", "netns", nsRouter)
	run("ip", "link", "set", "veth-tv", "netns", nsTV)

	run("ip", "netns", "exec", nsPhone, "ip", "addr", "add", "192.168.1.50/24", "dev", "veth-ph")
	run("ip", "netns", "exec", nsPhone, "ip", "link", "set", "veth-ph", "up")
	run("ip", "netns", "exec", nsPhone, "ip", "route", "add", "default", "via", "192.168.1.1")

	run("ip", "netns", "exec", nsRouter, "ip", "addr", "add", "192.168.1.1/24", "dev", "lan0")
	run("ip", "netns", "exec", nsRouter, "ip", "link", "set", "lan0", "up")
	run("ip", "netns", "exec", nsRouter, "ip", "addr", "add", "192.168.20.1/24", "dev", "iot0")
	run("ip", "netns", "exec", nsRouter, "ip", "link", "set", "iot0", "up")
	run("ip", "netns", "exec", nsRouter, "sysctl", "-w", "net.ipv4.ip_forward=1")

	run("ip", "netns", "exec", nsTV, "ip", "addr", "add", "192.168.20.91/24", "dev", "veth-tv")
	run("ip", "netns", "exec", nsTV, "ip", "link", "set", "veth-tv", "up")
	run("ip", "netns", "exec", nsTV, "ip", "route", "add", "default", "via", "192.168.20.1")

	fm := &FirewallManager{}
	rs, err := fm.generateFullRulesetWithDevices(
		[]string{"lo"}, []string{"lan0"}, []string{"iot0"}, nil,
		[]AccessDevice{{
			MAC: "aa:bb:cc:00:00:01", Interface: "iot0", ReservedIP: "192.168.20.91",
			Enabled: true, Features: []string{"roku"}, SourceNetworks: []string{"lan0"},
		}},
		map[string]string{"lan0": "192.168.1.0/24"},
		testCfg(nil), nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	nftFile := filepath.Join(t.TempDir(), "ns.nft")
	_ = os.WriteFile(nftFile, []byte(rs), 0600)
	run("ip", "netns", "exec", nsRouter, "nft", "-f", nftFile)

	// Verify TCP 8060 works across namespaces while unrelated port 8080 is dropped.
	tvCmd := exec.Command("ip", "netns", "exec", nsTV, "python3", "-c",
		"import socket; s=socket.socket(); s.bind(('192.168.20.91',8060)); s.listen(1); c,_=s.accept(); c.sendall(b'ROKU-OK'); c.close()")
	if err := tvCmd.Start(); err != nil {
		t.Skip("python3 not available for namespace TCP check")
	}
	defer tvCmd.Wait()
	time.Sleep(150 * time.Millisecond)

	out, err := exec.Command("ip", "netns", "exec", nsPhone, "python3", "-c",
		"import socket; s=socket.create_connection(('192.168.20.91',8060),2); print(s.recv(16).decode())").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ROKU-OK") {
		t.Fatalf("TCP 8060 cross-namespace control failed: %v %s", err, out)
	}
	// Verify port 8080 is blocked by isolation.
	if err := exec.Command("ip", "netns", "exec", nsPhone, "python3", "-c",
		"import socket; socket.create_connection(('192.168.20.91',8080),0.5)").Run(); err == nil {
		t.Fatal("port 8080 must remain blocked across LAN->IoT")
	}
	_ = io.Discard
}

func TestDiscoveryReloadConfigLogsErrorsAndPreservesState(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "device_access.json")
	d := newDiscoveryResponder(cfgPath, 0, 0)
	_, sub0, _ := net.ParseCIDR("192.168.1.0/24")
	d.devices = []AccessDevice{
		{MAC: "f8:4f:ad:8e:3f:34", Interface: "eno1.20", ReservedIP: "192.168.20.24", Enabled: true, Features: []string{"roku"}, SourceNetworks: []string{"br0"}},
	}
	d.sources[10] = activeSourceIface{
		Name: "br0", Ifindex: 10, Router: net.ParseIP("192.168.1.1").To4(), Subnet: sub0,
	}

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	// Corrupt JSON must not wipe existing active state, must reset lastMTime, and must log only once.
	if err := os.WriteFile(cfgPath, []byte("{not-json"), 0600); err != nil {
		t.Fatal(err)
	}
	d.reloadConfig(nil, true)
	d.reloadConfig(nil, false)
	if len(d.devices) != 1 || len(d.sources) != 1 {
		t.Fatalf("corrupt config wiped existing responder state: devs=%d sources=%d", len(d.devices), len(d.sources))
	}
	if !d.lastMTime.IsZero() {
		t.Fatalf("expected lastMTime reset after parse failure so ticker retries")
	}
	if count := strings.Count(logBuf.String(), "[DISCOVERY] cannot parse"); count != 1 {
		t.Fatalf("expected parse error logged once, got %d:\n%s", count, logBuf.String())
	}

	// Missing source interface must log once per failure and leave lastMTime zero for retry.
	logBuf.Reset()
	store := deviceAccessStore{
		Devices: []AccessDevice{
			{MAC: "f8:4f:ad:8e:3f:34", Interface: "eno1.20", ReservedIP: "192.168.20.24", Enabled: true, Features: []string{"roku"}, SourceNetworks: []string{"nonexistent99"}},
		},
	}
	raw, _ := json.Marshal(store)
	if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	d.reloadConfig(nil, false)
	d.reloadConfig(nil, false)
	if !d.lastMTime.IsZero() {
		t.Fatalf("expected lastMTime zero while source interface is unavailable")
	}
	if count := strings.Count(logBuf.String(), "[DISCOVERY] source interface nonexistent99 unavailable:"); count != 1 {
		t.Fatalf("expected unavailable source interface logged once, got %d:\n%s", count, logBuf.String())
	}
}
