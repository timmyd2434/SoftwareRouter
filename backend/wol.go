package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// parseMAC parses a MAC address from various formats
// Supports: AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, aabbccddeeff
func parseMAC(macAddr string) ([]byte, error) {
	// Remove common separators
	cleaned := strings.ReplaceAll(macAddr, ":", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ToLower(cleaned)

	// Validate format (12 hex characters)
	match, _ := regexp.MatchString("^[0-9a-f]{12}$", cleaned)
	if !match {
		return nil, fmt.Errorf("invalid MAC address format (expected 12 hex characters)")
	}

	// Convert to bytes
	mac, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("failed to decode MAC address: %w", err)
	}

	if len(mac) != 6 {
		return nil, fmt.Errorf("MAC address must be 6 bytes")
	}

	return mac, nil
}

// buildWakeOnLANPacket constructs the 102-byte magic packet (6x 0xFF + 16x MAC).
func buildWakeOnLANPacket(mac []byte) ([]byte, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("MAC address must be 6 bytes")
	}
	packet := make([]byte, 102)
	for i := 0; i < 6; i++ {
		packet[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*6:], mac)
	}
	return packet, nil
}

// parseWakeOnLANMagicPacket validates a raw UDP payload as a Wake-on-LAN magic packet (102 bytes,
// or 108 with a 6-byte SecureOn password) and returns the canonical lower-case target MAC.
func parseWakeOnLANMagicPacket(pkt []byte) (string, bool) {
	if len(pkt) != 102 && len(pkt) != 108 {
		return "", false
	}
	for i := 0; i < 6; i++ {
		if pkt[i] != 0xFF {
			return "", false
		}
	}
	macBytes := pkt[6:12]
	if macBytes[0]&0x01 != 0 {
		return "", false // multicast MAC cannot be a wake target
	}
	allZero := true
	for _, b := range macBytes {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", false
	}
	for i := 1; i < 16; i++ {
		if !bytes.Equal(pkt[6+i*6:12+i*6], macBytes) {
			return "", false
		}
	}
	return net.HardwareAddr(macBytes).String(), true
}

func directedBroadcastIPv4(ipn *net.IPNet) (net.IP, bool) {
	if ipn == nil || ipn.IP == nil || len(ipn.Mask) == 0 {
		return nil, false
	}
	v4 := ipn.IP.To4()
	if v4 == nil {
		return nil, false
	}
	mask := ipn.Mask
	if len(mask) == net.IPv6len {
		mask = mask[12:]
	}
	if len(mask) != net.IPv4len {
		return nil, false
	}
	bcast := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		bcast[i] = v4[i] | ^mask[i]
	}
	return bcast, true
}

func listenWoLSocket(localIP net.IP, ifaceName string) (net.PacketConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1); err != nil {
					sockErr = err
					return
				}
				if ifaceName != "" {
					// Best-effort device binding (requires root/CAP_NET_RAW on some kernels; local IP binding still selects the egress subnet).
					_ = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifaceName)
				}
			})
			return sockErr
		},
	}
	return lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("%s:0", localIP.String()))
}

func sendWoLPacketOnInterface(packet []byte, ifaceName string) error {
	ifc, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("interface %s not found: %w", ifaceName, err)
	}
	routerIP, subnet, ok := interfaceIPv4Subnet(*ifc)
	if !ok {
		return fmt.Errorf("interface %s has no IPv4 address", ifaceName)
	}
	bcast, _ := directedBroadcastIPv4(subnet)

	pc, err := listenWoLSocket(routerIP, ifaceName)
	if err != nil {
		return err
	}
	defer pc.Close()

	sent := false
	for _, port := range []int{9, 7} {
		if bcast != nil {
			if _, werr := pc.WriteTo(packet, &net.UDPAddr{IP: bcast, Port: port}); werr == nil {
				sent = true
			}
		}
		if _, werr := pc.WriteTo(packet, &net.UDPAddr{IP: net.IPv4bcast, Port: port}); werr == nil {
			sent = true
		}
	}
	if !sent {
		return fmt.Errorf("failed sending Wake-on-LAN packet on %s", ifaceName)
	}
	return nil
}

// SendWakeOnLANOnInterface transmits a Wake-on-LAN magic packet out a specific router interface.
func SendWakeOnLANOnInterface(macAddr, ifaceName string) error {
	mac, err := parseMAC(macAddr)
	if err != nil {
		return err
	}
	packet, err := buildWakeOnLANPacket(mac)
	if err != nil {
		return err
	}
	return sendWoLPacketOnInterface(packet, ifaceName)
}

func resolveWoLTargetInterfaces(mac string) []string {
	for _, dev := range getAccessDevicesSnapshot() {
		if sameMAC(dev.MAC, mac) && dev.Interface != "" {
			return []string{dev.Interface}
		}
	}

	wanIfaces, lanIfaces, guestIfaces, _ := classifyFirewallInterfaces()
	wanSet := make(map[string]bool, len(wanIfaces))
	for _, w := range wanIfaces {
		wanSet[w] = true
	}

	var nonWAN []string
	seen := map[string]bool{}
	for _, name := range append(append([]string{}, lanIfaces...), guestIfaces...) {
		if name == "lo" || name == "wg0" || wanSet[name] || seen[name] {
			continue
		}
		seen[name] = true
		nonWAN = append(nonWAN, name)
	}

	for _, c := range collectNetworkClients() {
		if !sameMAC(c.MAC, mac) {
			continue
		}
		if c.Device != "" && c.Device != "static" && !wanSet[c.Device] {
			return []string{c.Device}
		}
		if ip := net.ParseIP(c.IP).To4(); ip != nil {
			for _, name := range nonWAN {
				ifc, err := net.InterfaceByName(name)
				if err != nil {
					continue
				}
				if _, sub, ok := interfaceIPv4Subnet(*ifc); ok && sub.Contains(ip) {
					return []string{name}
				}
			}
		}
	}
	return nonWAN
}

// SendWakeOnLAN sends a Wake-on-LAN magic packet to the specified MAC address across the
// resolved target interface(s), falling back to global broadcast when no interface matches.
func SendWakeOnLAN(macAddr string) error {
	mac, err := parseMAC(macAddr)
	if err != nil {
		return err
	}
	packet, err := buildWakeOnLANPacket(mac)
	if err != nil {
		return err
	}

	sent := false
	for _, ifaceName := range resolveWoLTargetInterfaces(macAddr) {
		if err := sendWoLPacketOnInterface(packet, ifaceName); err == nil {
			sent = true
		}
	}
	if sent {
		return nil
	}

	// Fallback: default route limited broadcast on ports 9 and 7.
	for _, port := range []int{9, 7} {
		addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("255.255.255.255:%d", port))
		if err != nil {
			continue
		}
		conn, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			continue
		}
		_, err = conn.Write(packet)
		conn.Close()
		if err == nil {
			fmt.Printf("Wake-on-LAN packet sent to %s (port %d)\n", macAddr, port)
			return nil
		}
	}

	return fmt.Errorf("failed to send Wake-on-LAN packet")
}

// FormatMAC formats a MAC address in standard colon-separated format
func FormatMAC(macAddr string) (string, error) {
	mac, err := parseMAC(macAddr)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]), nil
}
