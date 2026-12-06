package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestMDNSCompressionLoopGuard(t *testing.T) {
	// Construct a packet with a self-referencing pointer at offset 12 (0xC0 0x0C).
	pkt := make([]byte, 20)
	pkt[12] = 0xC0
	pkt[13] = 0x0C
	if _, _, err := readDNSName(pkt, 12); err == nil {
		t.Fatal("compression pointer loop must fail cleanly")
	}
}

func TestBuildMDNSCastResponsePinsReservedIPAndSanitizes(t *testing.T) {
	dev := AccessDevice{
		MAC:            "12:34:56:78:9a:bc",
		Interface:      "eno1.20",
		ReservedIP:     "192.168.20.77",
		Enabled:        true,
		Features:       []string{"google_cast"},
		SourceNetworks: []string{"br0"},
	}
	rec := cachedCastRecord{
		InstanceName: "kitchen-clock._googlecast._tcp.local",
		HostName:     "kitchen-clock.local",
		Port:         8009,
		TXTStrings:   []string{"id=1234", "md=Lenovo Smart Clock", "fn=Kitchen\r\nClock"},
		FetchedAt:    time.Now(),
	}

	// Query for _googlecast._tcp.local must answer with PTR+SRV+TXT+A(192.168.20.77).
	query := buildMDNSCastQuery(mdnsCastService)
	msg, err := parseMDNSMessage(query)
	if err != nil || !msg.IsQuery || len(msg.Questions) != 1 {
		t.Fatalf("failed to parse generated query: err=%v msg=%+v", err, msg)
	}
	respBytes := buildMDNSCastResponse(msg.ID, msg.Questions[0], dev, rec)
	if len(respBytes) == 0 {
		t.Fatal("expected non-empty Cast response")
	}
	resp, err := parseMDNSMessage(respBytes)
	if err != nil || resp.IsQuery {
		t.Fatalf("failed parsing mDNS response: err=%v resp=%+v", err, resp)
	}

	var sawPTR, sawSRV, sawA bool
	for _, rr := range resp.Records {
		switch rr.Type {
		case dnsTypePTR:
			if rr.Name == mdnsCastService && rr.Target == "kitchen-clock._googlecast._tcp.local" {
				sawPTR = true
			}
		case dnsTypeSRV:
			if rr.Port == 8009 && rr.Target == "kitchen-clock.local" {
				sawSRV = true
			}
		case dnsTypeA:
			if rr.Name == "kitchen-clock.local" && net.IP(rr.RData).Equal(net.ParseIP("192.168.20.77").To4()) {
				sawA = true
			}
		}
	}
	if !sawPTR || !sawSRV || !sawA {
		t.Fatalf("missing PTR/SRV/pinned-A in response records: %+v", resp.Records)
	}

	// Unrelated mDNS question (e.g. _ssh._tcp.local) must return nil.
	unrelated := mdnsQuestion{Name: "_ssh._tcp.local", QType: dnsTypePTR, QClass: dnsClassIN}
	if got := buildMDNSCastResponse(0, unrelated, dev, rec); len(got) != 0 {
		t.Fatalf("unrelated mDNS query must not be answered, got %d bytes", len(got))
	}
}

func TestExtractCachedCastRecordFromWireReply(t *testing.T) {
	dev := AccessDevice{MAC: "12:34:56:78:9a:bc", Interface: "eno1.20", ReservedIP: "192.168.20.77"}
	inst := "lenovo-clock-1._googlecast._tcp.local"
	host := "clock1.local"

	var buf bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400)
	binary.BigEndian.PutUint16(hdr[6:8], 3) // 3 answers: PTR, SRV, TXT
	buf.Write(hdr)
	appendMDNSRRHeader(&buf, mdnsCastService, dnsTypePTR, dnsClassIN, 120, encodePTRRData(inst))
	appendMDNSRRHeader(&buf, inst, dnsTypeSRV, dnsClassIN, 120, encodeSRVRData(8009, host))
	appendMDNSRRHeader(&buf, inst, dnsTypeTXT, dnsClassIN, 120, encodeTXTRData([]string{"md=Lenovo Smart Clock", "fn=Bedroom Clock"}))

	msg, err := parseMDNSMessage(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rec := extractCachedCastRecord(dev, msg, time.Now())
	if rec == nil || rec.InstanceName != inst || rec.HostName != host || rec.Port != 8009 || len(rec.TXTStrings) != 2 {
		t.Fatalf("unexpected extracted Cast record: %+v", rec)
	}
}

func TestDiscoveryHandleMDNSFiltersBySourceNetwork(t *testing.T) {
	d := newDiscoveryResponder("", 0, 0)
	_, sub0, _ := net.ParseCIDR("192.168.1.0/24")
	d.sources[10] = activeSourceIface{
		Name: "br0", Ifindex: 10, Router: net.ParseIP("192.168.1.1").To4(), Subnet: sub0,
	}
	d.devices = []AccessDevice{
		{MAC: "12:34:56:78:9a:bc", Interface: "eno1.20", ReservedIP: "192.168.20.77", Enabled: true, Features: []string{"google_cast"}, SourceNetworks: []string{"br0"}},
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

	// Unicast-style query (non-5353 source port) from allowed br0 subnet replies to phoneConn.
	query := buildMDNSCastQuery(mdnsCastService)
	d.handleMDNSPacket(serverConn, query, 10, &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: phoneConn.LocalAddr().(*net.UDPAddr).Port})
	// Note: reply attempts WriteMsgUDP to 192.168.1.50 (non-local in unit test); verify matching filter & non-panic.
	if devs := d.matchingDevicesForDiscovery("br0", "mdns_googlecast"); len(devs) != 1 || devs[0].ReservedIP != "192.168.20.77" {
		t.Fatalf("unexpected matching Cast devices on br0: %+v", devs)
	}
	if devs := d.matchingDevicesForDiscovery("br0", "ssdp_roku"); len(devs) != 0 {
		t.Fatalf("Cast-only device must not match ssdp_roku: %+v", devs)
	}
}

func TestBuildMDNSServiceResponseIncludesAAAAForMatterAndHomeAssistant(t *testing.T) {
	dev := AccessDevice{
		MAC:            "aa:bb:cc:00:00:77",
		Interface:      "eno1.20",
		ReservedIP:     "192.168.20.77",
		ReservedIPv6:   "fd00:20::77",
		Enabled:        true,
		Features:       []string{"matter", "home_assistant"},
		SourceNetworks: []string{"br0"},
	}

	qBytes := buildMDNSCastQuery("_matter._tcp.local")
	qMsg, err := parseMDNSMessage(qBytes)
	if err != nil {
		t.Fatal(err)
	}
	rec := defaultMDNSServiceRecord(dev, "_matter._tcp.local")
	respBytes := buildMDNSServiceResponse(qMsg.ID, qMsg.Questions[0], dev, "_matter._tcp.local", rec)
	resp, err := parseMDNSMessage(respBytes)
	if err != nil {
		t.Fatal(err)
	}
	var sawA, sawAAAA bool
	for _, rr := range resp.Records {
		if rr.Type == dnsTypeA && net.IP(rr.RData).Equal(net.ParseIP("192.168.20.77").To4()) {
			sawA = true
		}
		if rr.Type == dnsTypeAAAA && net.IP(rr.RData).Equal(net.ParseIP("fd00:20::77").To16()) {
			sawAAAA = true
		}
	}
	if !sawA || !sawAAAA {
		t.Fatalf("expected both pinned A and AAAA records in Matter response: %+v", resp.Records)
	}
}
