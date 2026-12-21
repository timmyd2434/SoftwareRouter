package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ssdpMulticastAddr = "239.255.255.250"
	ssdpDefaultPort   = 1900
	ssdpMaxPacketSize = 2048
	rokuCacheTTL      = 60 * time.Second
	rokuProbeCooldown = 15 * time.Second
	rokuProbeTimeout  = 350 * time.Millisecond
)

type cachedRokuReply struct {
	USN       string
	Server    string
	Wakeup    string
	FetchedAt time.Time
}

type ssdpBucket struct {
	tokens float64
	last   time.Time
}

// ssdpRateLimiter bounds per-source-IP M-SEARCH responses and memory usage.
type ssdpRateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*ssdpBucket
	cap     float64
	rate    float64
}

func newSSDPRateLimiter(cap, ratePerSec float64) *ssdpRateLimiter {
	return &ssdpRateLimiter{
		buckets: make(map[string]*ssdpBucket),
		cap:     cap,
		rate:    ratePerSec,
	}
}

func (l *ssdpRateLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= 1024 {
			// Evict stale entries before accepting new sources.
			for k, v := range l.buckets {
				if now.Sub(v.last) > 2*time.Minute {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= 1024 {
				return false
			}
		}
		l.buckets[ip] = &ssdpBucket{tokens: l.cap - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.cap {
			b.tokens = l.cap
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// parseMSearch validates an incoming SSDP M-SEARCH packet and returns the requested ST if it
// targets Roku ECP or all devices.
func parseMSearch(pkt []byte) (st string, ok bool) {
	if len(pkt) == 0 || len(pkt) > ssdpMaxPacketSize {
		return "", false
	}
	text := strings.ReplaceAll(string(pkt), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		return "", false
	}
	reqLine := strings.ToUpper(strings.TrimSpace(lines[0]))
	if !strings.HasPrefix(reqLine, "M-SEARCH * HTTP/1.") {
		return "", false
	}
	hasDiscover := false
	for _, raw := range lines[1:] {
		line := strings.TrimSpace(raw)
		if line == "" {
			break
		}
		k, v, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "MAN":
			if strings.Contains(strings.ToLower(val), `"ssdp:discover"`) {
				hasDiscover = true
			}
		case "ST":
			low := strings.ToLower(val)
			if low == "roku:ecp" || low == "ssdp:all" {
				st = low
			}
		}
	}
	if !hasDiscover || st == "" {
		return "", false
	}
	return st, true
}

func sanitizeSSDPHeaderValue(v string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(v) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 200 {
			break
		}
	}
	return b.String()
}

// parseSSDPHeaders parses an HTTP/1.x 200 OK SSDP reply from an IoT device.
func parseSSDPHeaders(pkt []byte) (st, usn, server, location string, ok bool) {
	if len(pkt) == 0 || len(pkt) > ssdpMaxPacketSize {
		return "", "", "", "", false
	}
	text := strings.ReplaceAll(string(pkt), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 {
		return "", "", "", "", false
	}
	status := strings.ToUpper(strings.TrimSpace(lines[0]))
	if !strings.HasPrefix(status, "HTTP/1.") || !strings.Contains(status, " 200 ") {
		return "", "", "", "", false
	}
	for _, raw := range lines[1:] {
		line := strings.TrimSpace(raw)
		if line == "" {
			break
		}
		k, v, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		val := sanitizeSSDPHeaderValue(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "ST":
			st = val
		case "USN":
			usn = val
		case "SERVER":
			server = val
		case "LOCATION":
			location = val
		}
	}
	return st, usn, server, location, st != "" || usn != "" || location != ""
}

// parseSSDPWakeup returns a sanitized WAKEUP header value from an SSDP reply, if present.
func parseSSDPWakeup(pkt []byte) string {
	if len(pkt) == 0 || len(pkt) > ssdpMaxPacketSize {
		return ""
	}
	text := strings.ReplaceAll(string(pkt), "\r\n", "\n")
	for _, raw := range strings.Split(text, "\n")[1:] {
		line := strings.TrimSpace(raw)
		if line == "" {
			break
		}
		k, v, found := strings.Cut(line, ":")
		if found && strings.EqualFold(strings.TrimSpace(k), "WAKEUP") {
			return sanitizeSSDPHeaderValue(v)
		}
	}
	return ""
}

// buildRokuSSDPResponse formats the unicast SSDP reply sent to an authorized LAN client.
// LOCATION is always rewritten to the registered reserved IPv4 address and ECP port 8060, and
// WAKEUP advertises the device's MAC so the mobile app can send Wake-on-LAN across standby.
func buildRokuSSDPResponse(dev AccessDevice, cached *cachedRokuReply) []byte {
	macLower := strings.ToLower(dev.MAC)
	macHex := strings.ReplaceAll(macLower, ":", "")
	usn := "uuid:roku:ecp:" + macHex
	server := "Roku/12.0 UPnP/1.0 Roku/12.0"
	wakeup := fmt.Sprintf("MAC=%s;Timeout=10", macLower)
	if cached != nil {
		if cached.USN != "" {
			usn = sanitizeSSDPHeaderValue(cached.USN)
		}
		if cached.Server != "" {
			server = sanitizeSSDPHeaderValue(cached.Server)
		}
		if cached.Wakeup != "" && strings.Contains(strings.ToLower(cached.Wakeup), macLower) {
			wakeup = sanitizeSSDPHeaderValue(cached.Wakeup)
		}
	}
	loc := fmt.Sprintf("http://%s:8060/", dev.ReservedIP)
	return []byte(fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nCache-Control: max-age=3600\r\nExt:\r\nLocation: %s\r\nServer: %s\r\nST: roku:ecp\r\nUSN: %s\r\nWAKEUP: %s\r\n\r\n",
		loc, server, usn, wakeup,
	))
}

type activeSourceIface struct {
	Name    string
	Ifindex int
	Router  net.IP
	Subnet  *net.IPNet
	Router6 net.IP
	Subnet6 *net.IPNet
}

type discoveryResponder struct {
	configPath  string
	listenPort  int
	probePort   int
	limiter     *ssdpRateLimiter
	mdnsLimiter *ssdpRateLimiter
	wolLimiter  *ssdpRateLimiter
	wolSender   func(mac, iface string) error

	mu            sync.Mutex
	lastMTime     time.Time
	devices       []AccessDevice
	sources       map[int]activeSourceIface
	joined        map[int]bool
	wol9Joined    map[int]bool
	castJoined    map[int]bool
	mdns6Joined   map[int]bool
	wol9Conn      *net.UDPConn
	mdnsConn      *net.UDPConn
	mdns6Conn     *net.UDPConn
	lastConfigErr string
	sourceErrs    map[string]string
	cache         map[string]*cachedRokuReply  // mac -> reply
	castCache     map[string]*cachedCastRecord // mac|service -> mdns record
	lastProbe     map[string]time.Time         // mac -> last probe attempt
	castLastProbe map[string]time.Time         // mac|service -> last mDNS probe attempt
}

func newDiscoveryResponder(configPath string, listenPort, probePort int) *discoveryResponder {
	if configPath == "" {
		configPath = deviceAccessPath
	}
	if listenPort <= 0 {
		listenPort = ssdpDefaultPort
	}
	if probePort <= 0 {
		probePort = ssdpDefaultPort
	}
	return &discoveryResponder{
		configPath:    configPath,
		listenPort:    listenPort,
		probePort:     probePort,
		limiter:       newSSDPRateLimiter(12, 2.0),
		mdnsLimiter:   newSSDPRateLimiter(20, 4.0),
		wolLimiter:    newSSDPRateLimiter(6, 1.0),
		wolSender:     SendWakeOnLANOnInterface,
		sources:       make(map[int]activeSourceIface),
		joined:        make(map[int]bool),
		wol9Joined:    make(map[int]bool),
		castJoined:    make(map[int]bool),
		mdns6Joined:   make(map[int]bool),
		sourceErrs:    make(map[string]string),
		cache:         make(map[string]*cachedRokuReply),
		castCache:     make(map[string]*cachedCastRecord),
		lastProbe:     make(map[string]time.Time),
		castLastProbe: make(map[string]time.Time),
	}
}

func (d *discoveryResponder) reportConfigError(msg string) {
	d.mu.Lock()
	d.lastMTime = time.Time{}
	shouldLog := d.lastConfigErr != msg
	d.lastConfigErr = msg
	d.mu.Unlock()
	if shouldLog {
		log.Printf("[DISCOVERY] %s", msg)
	}
}

func resolveSourceInterfaces(wantedNames map[string]bool) (map[int]activeSourceIface, map[string]string) {
	names := make([]string, 0, len(wantedNames))
	for name := range wantedNames {
		names = append(names, name)
	}
	sort.Strings(names)

	newSources := make(map[int]activeSourceIface)
	srcErrs := make(map[string]string)
	for _, name := range names {
		ifc, ierr := net.InterfaceByName(name)
		if ierr != nil {
			srcErrs[name] = fmt.Sprintf("lookup failed: %v", ierr)
			continue
		}
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagMulticast == 0 {
			srcErrs[name] = fmt.Sprintf("not up with multicast enabled (flags=%s)", ifc.Flags)
			continue
		}
		v4, subnet, ok := interfaceIPv4Subnet(*ifc)
		if !ok {
			srcErrs[name] = "no usable IPv4 subnet assigned"
			continue
		}
		v6, subnet6, _ := interfaceIPv6Subnet(*ifc)
		newSources[ifc.Index] = activeSourceIface{
			Name:    name,
			Ifindex: ifc.Index,
			Router:  v4,
			Subnet:  subnet,
			Router6: v6,
			Subnet6: subnet6,
		}
	}
	return newSources, srcErrs
}

func (d *discoveryResponder) reloadConfig(conn *net.UDPConn, force bool) {
	fi, err := os.Stat(d.configPath)
	var devs []AccessDevice
	if err == nil {
		d.mu.Lock()
		sameTime := !force && fi.ModTime().Equal(d.lastMTime)
		d.mu.Unlock()
		if sameTime {
			return
		}
		data, rerr := os.ReadFile(d.configPath)
		if rerr != nil {
			d.reportConfigError(fmt.Sprintf("cannot read %s: %v", d.configPath, rerr))
			return
		}
		var store deviceAccessStore
		if uerr := json.Unmarshal(data, &store); uerr != nil {
			d.reportConfigError(fmt.Sprintf("cannot parse %s: %v", d.configPath, uerr))
			return
		}
		for _, dev := range store.Devices {
			if dev.Enabled && len(activePresetsForDevice(dev)) > 0 && len(dev.SourceNetworks) > 0 &&
				isValidInterfaceName(dev.Interface) && net.ParseIP(dev.ReservedIP).To4() != nil {
				devs = append(devs, dev)
			}
		}
	} else if !os.IsNotExist(err) {
		d.reportConfigError(fmt.Sprintf("cannot stat %s: %v", d.configPath, err))
		return
	}

	wantedNames := map[string]bool{}
	for _, dev := range devs {
		for _, src := range dev.SourceNetworks {
			if isValidInterfaceName(src) {
				wantedNames[src] = true
			}
		}
	}

	newSources, srcErrs := resolveSourceInterfaces(wantedNames)

	d.mu.Lock()
	d.lastConfigErr = ""
	if d.sourceErrs == nil {
		d.sourceErrs = make(map[string]string)
	}
	// Log interface resolution failures or recoveries only on state transitions to avoid 2s log spam.
	errNames := make([]string, 0, len(srcErrs))
	for name := range srcErrs {
		errNames = append(errNames, name)
	}
	sort.Strings(errNames)
	for _, name := range errNames {
		if d.sourceErrs[name] != srcErrs[name] {
			log.Printf("[DISCOVERY] source interface %s unavailable: %s", name, srcErrs[name])
		}
	}
	for name := range d.sourceErrs {
		if srcErrs[name] == "" && wantedNames[name] {
			log.Printf("[DISCOVERY] source interface %s is now active", name)
		}
	}
	d.sourceErrs = srcErrs

	if err == nil && len(srcErrs) == 0 {
		d.lastMTime = fi.ModTime()
	} else {
		// Retry on the next tick until all wanted source interfaces become ready.
		d.lastMTime = time.Time{}
	}
	d.devices = devs
	d.sources = newSources
	if conn != nil {
		d.syncMulticastLocked(conn)
	}
	if d.wol9Conn != nil {
		d.syncWoLMulticastLocked(d.wol9Conn)
	}
	if d.mdnsConn != nil {
		d.syncCastMulticastLocked(d.mdnsConn)
	}
	if d.mdns6Conn != nil {
		d.syncMDNS6MulticastLocked(d.mdns6Conn)
	}
	d.mu.Unlock()
}

func (d *discoveryResponder) wantedSourceSetLocked(discoveryKind string) map[int]activeSourceIface {
	wantedNames := map[string]bool{}
	for _, dev := range d.devices {
		if discoveryKind == "_mdns" {
			if !deviceHasMDNS(dev) {
				continue
			}
		} else if discoveryKind != "" && !deviceHasDiscovery(dev, discoveryKind) {
			continue
		}
		for _, src := range dev.SourceNetworks {
			wantedNames[src] = true
		}
	}
	out := make(map[int]activeSourceIface)
	for idx, src := range d.sources {
		if wantedNames[src.Name] {
			out[idx] = src
		}
	}
	return out
}

func syncMulticastGroup(conn *net.UDPConn, label string, maddr [4]byte, joined map[int]bool, wanted map[int]activeSourceIface) {
	raw, err := conn.SyscallConn()
	if err != nil {
		log.Printf("[DISCOVERY] SyscallConn failed (%s): %v", label, err)
		return
	}
	for idx := range joined {
		if _, want := wanted[idx]; !want {
			mreq := &unix.IPMreqn{Multiaddr: maddr, Ifindex: int32(idx)}
			_ = raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_DROP_MEMBERSHIP, mreq)
			})
			delete(joined, idx)
		}
	}
	for idx, src := range wanted {
		if joined[idx] {
			continue
		}
		mreq := &unix.IPMreqn{Multiaddr: maddr, Ifindex: int32(idx)}
		var joinErr error
		_ = raw.Control(func(fd uintptr) {
			joinErr = unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreq)
		})
		if joinErr != nil {
			log.Printf("[DISCOVERY] failed to join %s multicast on %s (ifindex=%d): %v", label, src.Name, idx, joinErr)
		} else {
			joined[idx] = true
			log.Printf("[DISCOVERY] joined %s multicast on %s (%s)", label, src.Name, src.Subnet.String())
		}
	}
}

func (d *discoveryResponder) syncMulticastLocked(conn *net.UDPConn) {
	wanted := d.wantedSourceSetLocked("ssdp_roku")
	syncMulticastGroup(conn, "SSDP", [4]byte{239, 255, 255, 250}, d.joined, wanted)
}

func (d *discoveryResponder) syncWoLMulticastLocked(conn *net.UDPConn) {
	if d.wol9Joined == nil {
		d.wol9Joined = make(map[int]bool)
	}
	wanted := d.wantedSourceSetLocked("ssdp_roku")
	syncMulticastGroup(conn, "WoL SSDP", [4]byte{239, 255, 255, 250}, d.wol9Joined, wanted)
}

func (d *discoveryResponder) syncCastMulticastLocked(conn *net.UDPConn) {
	wanted := d.wantedSourceSetLocked("_mdns")
	syncMulticastGroup(conn, "mDNS", [4]byte{224, 0, 0, 251}, d.castJoined, wanted)
}

func (d *discoveryResponder) syncMDNS6MulticastLocked(conn *net.UDPConn) {
	wanted := d.wantedSourceSetLocked("mdns_matter")
	raw, err := conn.SyscallConn()
	if err != nil {
		log.Printf("[DISCOVERY] SyscallConn failed (mDNSv6): %v", err)
		return
	}
	maddr := [16]byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb}
	for idx := range d.mdns6Joined {
		if _, want := wanted[idx]; !want {
			mreq := &unix.IPv6Mreq{Multiaddr: maddr, Interface: uint32(idx)}
			_ = raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IPV6, unix.IPV6_LEAVE_GROUP, mreq)
			})
			delete(d.mdns6Joined, idx)
		}
	}
	for idx, src := range wanted {
		if d.mdns6Joined[idx] {
			continue
		}
		mreq := &unix.IPv6Mreq{Multiaddr: maddr, Interface: uint32(idx)}
		var joinErr error
		_ = raw.Control(func(fd uintptr) {
			joinErr = unix.SetsockoptIPv6Mreq(int(fd), unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, mreq)
		})
		if joinErr != nil {
			log.Printf("[DISCOVERY] failed to join mDNSv6 multicast on %s (ifindex=%d): %v", src.Name, idx, joinErr)
		} else {
			d.mdns6Joined[idx] = true
			log.Printf("[DISCOVERY] joined mDNSv6 multicast on %s", src.Name)
		}
	}
}

func (d *discoveryResponder) matchingDevices(sourceIface string) []AccessDevice {
	return d.matchingDevicesForDiscovery(sourceIface, "")
}

func (d *discoveryResponder) matchingDevicesForDiscovery(sourceIface, discoveryKind string) []AccessDevice {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []AccessDevice
	for _, dev := range d.devices {
		if discoveryKind == "_mdns" {
			if !deviceHasMDNS(dev) {
				continue
			}
		} else if discoveryKind != "" && !deviceHasDiscovery(dev, discoveryKind) {
			continue
		}
		for _, s := range dev.SourceNetworks {
			if s == sourceIface {
				out = append(out, dev)
				break
			}
		}
	}
	return out
}

func deviceAllowsSourceIPv4(dev AccessDevice, srcV4 net.IP) bool {
	if len(dev.AllowedSourceIPs) == 0 {
		return true
	}
	srcStr := srcV4.String()
	for _, allowed := range dev.AllowedSourceIPs {
		if strings.TrimSpace(allowed) == srcStr {
			return true
		}
	}
	return false
}

func (d *discoveryResponder) getOrProbeReply(dev AccessDevice, now time.Time) *cachedRokuReply {
	d.mu.Lock()
	c := d.cache[dev.MAC]
	if c != nil && now.Sub(c.FetchedAt) < rokuCacheTTL {
		cp := *c
		d.mu.Unlock()
		return &cp
	}
	last := d.lastProbe[dev.MAC]
	shouldProbe := last.IsZero() || now.Sub(last) >= rokuProbeCooldown
	if shouldProbe {
		d.lastProbe[dev.MAC] = now
	}
	d.mu.Unlock()

	if shouldProbe {
		if fresh := d.probeDevice(dev); fresh != nil {
			d.mu.Lock()
			d.cache[dev.MAC] = fresh
			d.mu.Unlock()
			return fresh
		}
	}
	if c != nil {
		cp := *c
		return &cp
	}
	return nil
}

func (d *discoveryResponder) probeDevice(dev AccessDevice) *cachedRokuReply {
	ifc, err := net.InterfaceByName(dev.Interface)
	if err != nil {
		return nil
	}
	routerIP, _, ok := interfaceIPv4Subnet(*ifc)
	if !ok {
		return nil
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: routerIP, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_IF, &unix.IPMreqn{Ifindex: int32(ifc.Index)})
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 1)
		})
	}

	probe := []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: roku:ecp\r\n\r\n")
	dst := &net.UDPAddr{IP: net.ParseIP(ssdpMulticastAddr).To4(), Port: d.probePort}
	if _, err := conn.WriteToUDP(probe, dst); err != nil {
		return nil
	}

	_ = conn.SetReadDeadline(time.Now().Add(rokuProbeTimeout))
	buf := make([]byte, ssdpMaxPacketSize)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return nil
		}
		if raddr == nil || raddr.IP.String() != dev.ReservedIP {
			continue
		}
		st, usn, server, _, parsed := parseSSDPHeaders(buf[:n])
		if !parsed {
			continue
		}
		if st != "" && !strings.EqualFold(st, "roku:ecp") {
			continue
		}
		return &cachedRokuReply{
			USN:       usn,
			Server:    server,
			Wakeup:    parseSSDPWakeup(buf[:n]),
			FetchedAt: time.Now(),
		}
	}
}

func pktInfoFromOOB(oob []byte) (ifindex int, ok bool) {
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, false
	}
	for _, scm := range scms {
		if scm.Header.Level == unix.IPPROTO_IP && scm.Header.Type == unix.IP_PKTINFO && len(scm.Data) >= unix.SizeofInet4Pktinfo {
			var info unix.Inet4Pktinfo
			// In Linux struct in_pktinfo: ipi_ifindex is the first int32 (4 bytes).
			idx := int(int32(scm.Data[0]) | int32(scm.Data[1])<<8 | int32(scm.Data[2])<<16 | int32(scm.Data[3])<<24)
			_ = info
			return idx, idx > 0
		}
	}
	return 0, false
}

func pktInfoOutOOB(ifindex int, srcIP net.IP) []byte {
	v4 := srcIP.To4()
	if v4 == nil || ifindex <= 0 {
		return nil
	}
	// Construct raw cmsghdr (16 bytes on 64-bit) + in_pktinfo (12 bytes) via unix.CmsgSpace.
	space := unix.CmsgSpace(unix.SizeofInet4Pktinfo)
	buf := make([]byte, space)
	hdrLen := len(buf) - unix.CmsgLen(0)
	_ = hdrLen
	// Populate cmsghdr fields portably via CmsgLen:
	cmsgLen := unix.CmsgLen(unix.SizeofInet4Pktinfo)
	// Write header using unix helper layout: cmsg_len (uintptr/size_t), level (int32), type (int32)
	ptrSize := len(buf) - unix.CmsgLen(unix.SizeofInet4Pktinfo)
	_ = ptrSize
	// On Linux 64-bit: cmsg_len=8B, cmsg_level=4B, cmsg_type=4B; 32-bit: 4B+4B+4B.
	hdrSize := unix.CmsgLen(0)
	if hdrSize == 16 {
		buf[0] = byte(cmsgLen)
		buf[1] = byte(cmsgLen >> 8)
		buf[8] = byte(unix.IPPROTO_IP)
		buf[12] = byte(unix.IP_PKTINFO)
	} else {
		buf[0] = byte(cmsgLen)
		buf[1] = byte(cmsgLen >> 8)
		buf[4] = byte(unix.IPPROTO_IP)
		buf[8] = byte(unix.IP_PKTINFO)
	}
	data := buf[hdrSize : hdrSize+unix.SizeofInet4Pktinfo]
	data[0] = byte(ifindex)
	data[1] = byte(ifindex >> 8)
	data[2] = byte(ifindex >> 16)
	data[3] = byte(ifindex >> 24)
	copy(data[4:8], v4)
	return buf[:cmsgLen]
}

func (d *discoveryResponder) handlePacket(conn *net.UDPConn, pkt []byte, ifindex int, raddr *net.UDPAddr) {
	if raddr == nil || raddr.IP == nil {
		return
	}
	srcV4 := raddr.IP.To4()
	if srcV4 == nil {
		return
	}

	d.mu.Lock()
	srcInfo, ok := d.sources[ifindex]
	d.mu.Unlock()
	if !ok || srcInfo.Subnet == nil || !srcInfo.Subnet.Contains(srcV4) {
		return
	}

	now := time.Now()
	if !d.limiter.allow(srcV4.String(), now) {
		return
	}
	if _, ok := parseMSearch(pkt); !ok {
		return
	}

	devs := d.matchingDevicesForDiscovery(srcInfo.Name, "ssdp_roku")
	if len(devs) == 0 {
		return
	}
	oobOut := pktInfoOutOOB(srcInfo.Ifindex, srcInfo.Router)
	for _, dev := range devs {
		if !deviceAllowsSourceIPv4(dev, srcV4) {
			continue
		}
		cached := d.getOrProbeReply(dev, now)
		resp := buildRokuSSDPResponse(dev, cached)
		if _, _, err := conn.WriteMsgUDP(resp, oobOut, raddr); err != nil {
			log.Printf("[DISCOVERY] failed replying to %s for %s: %v", raddr, dev.MAC, err)
		}
	}
}

func (d *discoveryResponder) matchingDeviceByMAC(sourceIface, targetMAC string) (AccessDevice, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, dev := range d.devices {
		if !sameMAC(dev.MAC, targetMAC) {
			continue
		}
		for _, s := range dev.SourceNetworks {
			if s == sourceIface {
				return dev, true
			}
		}
	}
	return AccessDevice{}, false
}

// handleWoLPacket relays valid Wake-on-LAN magic packets from authorized source networks onto the
// matching registered device's isolated interface so cross-VLAN Roku apps can wake sleeping TVs.
func (d *discoveryResponder) handleWoLPacket(pkt []byte, ifindex int, raddr *net.UDPAddr) {
	if raddr == nil || raddr.IP == nil {
		return
	}
	srcV4 := raddr.IP.To4()
	if srcV4 == nil {
		return
	}
	d.mu.Lock()
	srcInfo, ok := d.sources[ifindex]
	d.mu.Unlock()
	if !ok || srcInfo.Subnet == nil || !srcInfo.Subnet.Contains(srcV4) {
		return
	}
	if d.wolLimiter != nil && !d.wolLimiter.allow(srcV4.String(), time.Now()) {
		return
	}
	targetMAC, ok := parseWakeOnLANMagicPacket(pkt)
	if !ok {
		return
	}
	dev, ok := d.matchingDeviceByMAC(srcInfo.Name, targetMAC)
	if !ok {
		log.Printf("[DISCOVERY] WoL magic packet for %s from %s (%s) ignored: no matching enabled device authorized for %s",
			targetMAC, srcV4, srcInfo.Name, srcInfo.Name)
		return
	}
	if !deviceAllowsSourceIPv4(dev, srcV4) {
		log.Printf("[DISCOVERY] WoL magic packet for %s from %s (%s) ignored: source IP not in allowed controller list",
			dev.MAC, srcV4, srcInfo.Name)
		return
	}
	sender := d.wolSender
	if sender == nil {
		sender = SendWakeOnLANOnInterface
	}
	if err := sender(dev.MAC, dev.Interface); err != nil {
		log.Printf("[DISCOVERY] WoL relay from %s (%s) to %s on %s failed: %v", srcV4, srcInfo.Name, dev.MAC, dev.Interface, err)
		return
	}
	log.Printf("[DISCOVERY] Relayed WoL for %s from %s (%s) onto %s", dev.MAC, srcV4, srcInfo.Name, dev.Interface)
}

func (d *discoveryResponder) listenAndServeWoL(ctx context.Context, port int) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1); err != nil {
					sockErr = err
					return
				}
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1); err != nil {
					sockErr = err
				}
			})
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		log.Printf("[DISCOVERY] WoL relay listener on UDP %d unavailable: %v", port, err)
		return
	}
	log.Printf("[DISCOVERY] Listening for Wake-on-LAN magic packets on UDP port %d", port)
	conn := pc.(*net.UDPConn)
	defer conn.Close()

	if port == 9 {
		d.mu.Lock()
		d.wol9Conn = conn
		d.syncWoLMulticastLocked(conn)
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			if d.wol9Conn == conn {
				d.wol9Conn = nil
			}
			d.mu.Unlock()
		}()
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	buf := make([]byte, 256)
	oob := make([]byte, 256)
	for {
		n, oobn, _, raddr, err := conn.ReadMsgUDP(buf, oob)
		if err != nil {
			return
		}
		ifidx, ok := pktInfoFromOOB(oob[:oobn])
		if !ok {
			continue
		}
		pktCopy := append([]byte(nil), buf[:n]...)
		d.handleWoLPacket(pktCopy, ifidx, raddr)
	}
}

func (d *discoveryResponder) getOrProbeMDNSRecord(dev AccessDevice, serviceName string, now time.Time) cachedCastRecord {
	cacheKey := dev.MAC + "|" + serviceName
	d.mu.Lock()
	c := d.castCache[cacheKey]
	if c != nil && now.Sub(c.FetchedAt) < rokuCacheTTL {
		cp := *c
		d.mu.Unlock()
		return cp
	}
	last := d.castLastProbe[cacheKey]
	shouldProbe := last.IsZero() || now.Sub(last) >= rokuProbeCooldown
	if shouldProbe {
		d.castLastProbe[cacheKey] = now
	}
	d.mu.Unlock()

	if shouldProbe {
		if fresh := d.probeMDNSServiceDevice(dev, serviceName); fresh != nil {
			d.mu.Lock()
			d.castCache[cacheKey] = fresh
			d.mu.Unlock()
			return *fresh
		}
	}
	if c != nil {
		return *c
	}
	return defaultMDNSServiceRecord(dev, serviceName)
}

func (d *discoveryResponder) probeMDNSServiceDevice(dev AccessDevice, serviceName string) *cachedCastRecord {
	ifc, err := net.InterfaceByName(dev.Interface)
	if err != nil {
		return nil
	}
	routerIP, _, ok := interfaceIPv4Subnet(*ifc)
	if !ok {
		return nil
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: routerIP, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	if raw, err := conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_IF, &unix.IPMreqn{Ifindex: int32(ifc.Index)})
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 255)
		})
	}

	probe := buildMDNSCastQuery(serviceName)
	dst := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastAddr).To4(), Port: mdnsDefaultPort}
	if _, err := conn.WriteToUDP(probe, dst); err != nil {
		return nil
	}

	_ = conn.SetReadDeadline(time.Now().Add(rokuProbeTimeout))
	buf := make([]byte, mdnsMaxPacketSize)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return nil
		}
		if raddr == nil || raddr.IP.String() != dev.ReservedIP {
			continue
		}
		msg, err := parseMDNSMessage(buf[:n])
		if err != nil || msg.IsQuery {
			continue
		}
		if rec := extractCachedServiceRecord(dev, serviceName, msg, time.Now()); rec != nil {
			return rec
		}
	}
}

func (d *discoveryResponder) handleMDNSPacket(conn *net.UDPConn, pkt []byte, ifindex int, raddr *net.UDPAddr) {
	if raddr == nil || raddr.IP == nil {
		return
	}
	srcV4 := raddr.IP.To4()
	if srcV4 == nil {
		return
	}
	d.mu.Lock()
	srcInfo, ok := d.sources[ifindex]
	d.mu.Unlock()
	if !ok || srcInfo.Subnet == nil || !srcInfo.Subnet.Contains(srcV4) {
		return
	}
	now := time.Now()
	if d.mdnsLimiter != nil && !d.mdnsLimiter.allow(srcV4.String(), now) {
		return
	}
	msg, err := parseMDNSMessage(pkt)
	if err != nil || !msg.IsQuery || len(msg.Questions) == 0 {
		return
	}
	devs := d.matchingDevicesForDiscovery(srcInfo.Name, "_mdns")
	if len(devs) == 0 {
		return
	}

	oobOut := pktInfoOutOOB(srcInfo.Ifindex, srcInfo.Router)
	mcastDst := &net.UDPAddr{IP: net.ParseIP(mdnsMulticastAddr).To4(), Port: mdnsDefaultPort}

	for _, dev := range devs {
		if !deviceAllowsSourceIPv4(dev, srcV4) {
			continue
		}
		for _, svc := range deviceMDNSServices(dev) {
			rec := d.getOrProbeMDNSRecord(dev, svc, now)
			for _, q := range msg.Questions {
				resp := buildMDNSServiceResponse(msg.ID, q, dev, svc, rec)
				if len(resp) == 0 {
					continue
				}
				dst := mcastDst
				if raddr.Port != mdnsDefaultPort || q.UnicastResponse {
					dst = raddr
				}
				if _, _, err := conn.WriteMsgUDP(resp, oobOut, dst); err != nil {
					log.Printf("[DISCOVERY] failed mDNS reply to %s for %s: %v", dst, dev.MAC, err)
				}
			}
		}
	}
}

func pktInfo6FromOOB(oob []byte) (ifindex int, ok bool) {
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, false
	}
	for _, scm := range scms {
		if scm.Header.Level == unix.IPPROTO_IPV6 && scm.Header.Type == unix.IPV6_PKTINFO && len(scm.Data) >= 20 {
			idx := int(int32(scm.Data[16]) | int32(scm.Data[17])<<8 | int32(scm.Data[18])<<16 | int32(scm.Data[19])<<24)
			return idx, idx > 0
		}
	}
	return 0, false
}

func pktInfo6OutOOB(ifindex int) []byte {
	if ifindex <= 0 {
		return nil
	}
	space := unix.CmsgSpace(20)
	buf := make([]byte, space)
	cmsgLen := unix.CmsgLen(20)
	hdrSize := unix.CmsgLen(0)
	if hdrSize == 16 {
		buf[0] = byte(cmsgLen)
		buf[1] = byte(cmsgLen >> 8)
		buf[8] = byte(unix.IPPROTO_IPV6)
		buf[12] = byte(unix.IPV6_PKTINFO)
	} else {
		buf[0] = byte(cmsgLen)
		buf[1] = byte(cmsgLen >> 8)
		buf[4] = byte(unix.IPPROTO_IPV6)
		buf[8] = byte(unix.IPV6_PKTINFO)
	}
	data := buf[hdrSize : hdrSize+20]
	data[16] = byte(ifindex)
	data[17] = byte(ifindex >> 8)
	data[18] = byte(ifindex >> 16)
	data[19] = byte(ifindex >> 24)
	return buf[:cmsgLen]
}

func (d *discoveryResponder) handleMDNS6Packet(conn *net.UDPConn, pkt []byte, ifindex int, raddr *net.UDPAddr) {
	if raddr == nil || raddr.IP == nil || raddr.IP.To4() != nil {
		return
	}
	srcV6 := raddr.IP.To16()
	if srcV6 == nil || srcV6.IsLoopback() || srcV6.IsMulticast() {
		return
	}
	d.mu.Lock()
	srcInfo, ok := d.sources[ifindex]
	d.mu.Unlock()
	if !ok {
		return
	}
	if !srcV6.IsLinkLocalUnicast() && (srcInfo.Subnet6 == nil || !srcInfo.Subnet6.Contains(srcV6)) {
		return
	}
	now := time.Now()
	if d.mdnsLimiter != nil && !d.mdnsLimiter.allow(srcV6.String(), now) {
		return
	}
	msg, err := parseMDNSMessage(pkt)
	if err != nil || !msg.IsQuery || len(msg.Questions) == 0 {
		return
	}
	devs := d.matchingDevicesForDiscovery(srcInfo.Name, "mdns_matter")
	if len(devs) == 0 {
		return
	}

	oobOut := pktInfo6OutOOB(srcInfo.Ifindex)
	mcastDst := &net.UDPAddr{IP: net.ParseIP(mdns6MulticastAddr), Zone: srcInfo.Name, Port: mdnsDefaultPort}
	for _, dev := range devs {
		for _, svc := range deviceMDNSServices(dev) {
			rec := d.getOrProbeMDNSRecord(dev, svc, now)
			for _, q := range msg.Questions {
				resp := buildMDNSServiceResponse(msg.ID, q, dev, svc, rec)
				if len(resp) == 0 {
					continue
				}
				dst := mcastDst
				if raddr.Port != mdnsDefaultPort || q.UnicastResponse {
					dst = raddr
				}
				if _, _, err := conn.WriteMsgUDP(resp, oobOut, dst); err != nil {
					log.Printf("[DISCOVERY] failed mDNSv6 reply to %s for %s: %v", dst, dev.MAC, err)
				}
			}
		}
	}
}

func (d *discoveryResponder) listenAndServeMDNS6(ctx context.Context) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); err != nil {
					sockErr = err
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255)
			})
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp6", fmt.Sprintf("[::]:%d", mdnsDefaultPort))
	if err != nil {
		log.Printf("[DISCOVERY] mDNSv6 listener on UDP %d unavailable: %v", mdnsDefaultPort, err)
		return
	}
	conn := pc.(*net.UDPConn)
	defer conn.Close()

	d.mu.Lock()
	d.mdns6Conn = conn
	d.syncMDNS6MulticastLocked(conn)
	d.mu.Unlock()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	buf := make([]byte, mdnsMaxPacketSize+1)
	oob := make([]byte, 256)
	for {
		n, oobn, _, raddr, err := conn.ReadMsgUDP(buf, oob)
		if err != nil {
			return
		}
		if n > mdnsMaxPacketSize {
			continue
		}
		ifidx, ok := pktInfo6FromOOB(oob[:oobn])
		if !ok {
			continue
		}
		pktCopy := append([]byte(nil), buf[:n]...)
		d.handleMDNS6Packet(conn, pktCopy, ifidx, raddr)
	}
}

func (d *discoveryResponder) listenAndServeMDNS(ctx context.Context) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1); err != nil {
					sockErr = err
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 255)
			})
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", mdnsDefaultPort))
	if err != nil {
		log.Printf("[DISCOVERY] mDNS listener on UDP %d unavailable: %v", mdnsDefaultPort, err)
		return
	}
	conn := pc.(*net.UDPConn)
	defer conn.Close()

	d.mu.Lock()
	d.mdnsConn = conn
	d.syncCastMulticastLocked(conn)
	d.mu.Unlock()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	buf := make([]byte, mdnsMaxPacketSize+1)
	oob := make([]byte, 256)
	for {
		n, oobn, _, raddr, err := conn.ReadMsgUDP(buf, oob)
		if err != nil {
			return
		}
		if n > mdnsMaxPacketSize {
			continue
		}
		ifidx, ok := pktInfoFromOOB(oob[:oobn])
		if !ok {
			continue
		}
		pktCopy := append([]byte(nil), buf[:n]...)
		d.handleMDNSPacket(conn, pktCopy, ifidx, raddr)
	}
}

func (d *discoveryResponder) listenAndServe(ctx context.Context) error {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			_ = c.Control(func(fd uintptr) {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1); err != nil {
					sockErr = err
				}
			})
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", d.listenPort))
	if err != nil {
		return err
	}
	conn := pc.(*net.UDPConn)
	defer conn.Close()

	d.reloadConfig(conn, true)

	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = conn.Close()
				return
			case <-done:
				return
			case <-ticker.C:
				d.reloadConfig(conn, false)
			}
		}
	}()

	buf := make([]byte, ssdpMaxPacketSize+1)
	oob := make([]byte, 256)
	for {
		n, oobn, _, raddr, err := conn.ReadMsgUDP(buf, oob)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n > ssdpMaxPacketSize {
			continue
		}
		ifidx, ok := pktInfoFromOOB(oob[:oobn])
		if !ok {
			continue
		}
		pktCopy := append([]byte(nil), buf[:n]...)
		d.handlePacket(conn, pktCopy, ifidx, raddr)
	}
}

func runDiscoveryService() {
	log.Println("[DISCOVERY] Starting SoftRouter SSDP discovery responder...")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	resp := newDiscoveryResponder(deviceAccessPath, ssdpDefaultPort, ssdpDefaultPort)
	go resp.listenAndServeWoL(ctx, 9)
	go resp.listenAndServeWoL(ctx, 7)
	go resp.listenAndServeMDNS(ctx)
	go resp.listenAndServeMDNS6(ctx)
	if err := resp.listenAndServe(ctx); err != nil {
		log.Fatalf("[DISCOVERY] Discovery service exited with error: %v", err)
	}
}
