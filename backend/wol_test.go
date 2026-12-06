package main

import (
	"net"
	"testing"
)

func TestParseWakeOnLANMagicPacket(t *testing.T) {
	mac, err := parseMAC("F8:4F:AD:8E:3F:34")
	if err != nil {
		t.Fatal(err)
	}
	pkt, err := buildWakeOnLANPacket(mac)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := parseWakeOnLANMagicPacket(pkt)
	if !ok || got != "f8:4f:ad:8e:3f:34" {
		t.Fatalf("got (%q, %v), want f8:4f:ad:8e:3f:34", got, ok)
	}

	// 108-byte SecureOn magic packet is also valid.
	withPass := append(append([]byte(nil), pkt...), 1, 2, 3, 4, 5, 6)
	if got2, ok2 := parseWakeOnLANMagicPacket(withPass); !ok2 || got2 != "f8:4f:ad:8e:3f:34" {
		t.Fatalf("SecureOn packet failed: (%q, %v)", got2, ok2)
	}

	// Reject corrupted repetition, short packet, multicast, and all-zero MAC.
	bad := append([]byte(nil), pkt...)
	bad[100] ^= 0xff
	if _, ok := parseWakeOnLANMagicPacket(bad); ok {
		t.Error("corrupted magic packet must be rejected")
	}
	if _, ok := parseWakeOnLANMagicPacket(pkt[:101]); ok {
		t.Error("truncated packet must be rejected")
	}
	mcast, _ := parseMAC("01:00:5e:00:00:01")
	mcastPkt, _ := buildWakeOnLANPacket(mcast)
	if _, ok := parseWakeOnLANMagicPacket(mcastPkt); ok {
		t.Error("multicast target MAC must be rejected")
	}
	zeroPkt, _ := buildWakeOnLANPacket(make([]byte, 6))
	if _, ok := parseWakeOnLANMagicPacket(zeroPkt); ok {
		t.Error("all-zero MAC must be rejected")
	}
}

func TestDirectedBroadcastIPv4(t *testing.T) {
	_, sub, err := net.ParseCIDR("192.168.20.0/24")
	if err != nil {
		t.Fatal(err)
	}
	bcast, ok := directedBroadcastIPv4(sub)
	if !ok || bcast.String() != "192.168.20.255" {
		t.Fatalf("got (%v, %v), want 192.168.20.255", bcast, ok)
	}
}
