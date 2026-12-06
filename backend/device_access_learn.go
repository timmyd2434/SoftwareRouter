package main

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	learnLogPrefix   = "[DA-LEARN]"
	learnSessionTTL  = 5 * time.Minute
	maxLearnSessions = 4
	maxLearnedFlows  = 64
)

// LearnedFlow represents an aggregated blocked packet flow observed while Learn Mode is active.
type LearnedFlow struct {
	Direction string    `json:"direction"` // "device_to_source" | "source_to_device"
	Proto     string    `json:"proto"`     // "UDP", "TCP", "ICMP", ...
	SrcIP     string    `json:"src_ip"`
	DstIP     string    `json:"dst_ip"`
	SrcPort   int       `json:"src_port"`
	DstPort   int       `json:"dst_port"`
	InIface   string    `json:"in_iface"`
	OutIface  string    `json:"out_iface"`
	Packets   int       `json:"packets"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// LearnSessionView is the API response describing a device's current or most recent learn session.
type LearnSessionView struct {
	MAC              string        `json:"mac"`
	Active           bool          `json:"active"`
	Interface        string        `json:"interface,omitempty"`
	ReservedIP       string        `json:"reserved_ip,omitempty"`
	SourceNetworks   []string      `json:"source_networks"`
	StartedAt        string        `json:"started_at,omitempty"`
	ExpiresAt        string        `json:"expires_at,omitempty"`
	RemainingSeconds int           `json:"remaining_seconds"`
	Flows            []LearnedFlow `json:"flows"`
	LogWarning       string        `json:"log_warning,omitempty"`
}

type learnSessionSnapshot struct {
	MAC            string
	Interface      string
	ReservedIP     string
	SourceNetworks []string
	StartedAt      time.Time
	ExpiresAt      time.Time
	StoppedAt      time.Time
	Active         bool
}

type learnSession struct {
	learnSessionSnapshot
	flows []LearnedFlow
	timer *time.Timer
}

var (
	deviceLearnMu       sync.Mutex
	deviceLearnSessions = map[string]*learnSession{}

	learnKernelLogReader = func() (string, error) {
		out, err := runPrivilegedCombinedOutput("journalctl", "-k", "-n", "1000", "-o", "short-unix", "--no-pager")
		return string(out), err
	}
	learnFirewallApplier = func() error {
		if firewallManager == nil {
			return nil
		}
		return firewallManager.ApplyFirewallRules(true)
	}
)

func activeLearnMACSet() map[string]bool {
	now := time.Now()
	deviceLearnMu.Lock()
	defer deviceLearnMu.Unlock()
	pruneExpiredLearnLocked(now)
	out := make(map[string]bool, len(deviceLearnSessions))
	for mac, s := range deviceLearnSessions {
		if s.Active {
			out[mac] = true
		}
	}
	return out
}

func activeLearnSessionsSnapshot(now time.Time) []learnSessionSnapshot {
	deviceLearnMu.Lock()
	defer deviceLearnMu.Unlock()
	pruneExpiredLearnLocked(now)
	out := make([]learnSessionSnapshot, 0, len(deviceLearnSessions))
	for _, s := range deviceLearnSessions {
		if !s.Active {
			continue
		}
		cp := s.learnSessionSnapshot
		cp.SourceNetworks = append([]string(nil), s.SourceNetworks...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

func pruneExpiredLearnLocked(now time.Time) bool {
	changed := false
	for _, s := range deviceLearnSessions {
		if s.Active && !now.Before(s.ExpiresAt) {
			s.Active = false
			s.StoppedAt = s.ExpiresAt
			if s.timer != nil {
				s.timer.Stop()
				s.timer = nil
			}
			changed = true
		}
	}
	return changed
}

func countActiveLearnLocked() int {
	n := 0
	for _, s := range deviceLearnSessions {
		if s.Active {
			n++
		}
	}
	return n
}

func startLearnSession(env deviceEnv, macIn string) (LearnSessionView, error) {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return LearnSessionView{}, err
	}

	deviceAccessMu.Lock()
	ensureDeviceAccessLoadedLocked()
	idx := findAccessDeviceLocked(mac)
	if idx < 0 {
		deviceAccessMu.Unlock()
		return LearnSessionView{}, notFound("this device is not registered")
	}
	dev := deviceAccess.Devices[idx]
	srcNets := append([]string(nil), dev.SourceNetworks...)
	deviceAccessMu.Unlock()

	if !dev.Enabled || len(srcNets) == 0 {
		return LearnSessionView{}, badRequest("enable access and choose at least one source network before starting learn mode")
	}

	avail := map[string]bool{}
	for _, sn := range env.SourceNetworks() {
		avail[sn.Interface] = true
	}
	activeSources := make([]string, 0, len(srcNets))
	for _, s := range srcNets {
		if avail[s] {
			activeSources = append(activeSources, s)
		}
	}
	if len(activeSources) == 0 {
		return LearnSessionView{}, badRequest("none of this device's selected source networks are currently active")
	}

	now := time.Now()
	deviceLearnMu.Lock()
	pruneExpiredLearnLocked(now)
	prev := deviceLearnSessions[mac]
	if (prev == nil || !prev.Active) && countActiveLearnLocked() >= maxLearnSessions {
		deviceLearnMu.Unlock()
		return LearnSessionView{}, badRequest("too many active learn sessions (max %d); stop another one first", maxLearnSessions)
	}
	if prev != nil && prev.timer != nil {
		prev.timer.Stop()
	}
	sess := &learnSession{
		learnSessionSnapshot: learnSessionSnapshot{
			MAC:            mac,
			Interface:      dev.Interface,
			ReservedIP:     dev.ReservedIP,
			SourceNetworks: activeSources,
			StartedAt:      now,
			ExpiresAt:      now.Add(learnSessionTTL),
			Active:         true,
		},
	}
	sess.timer = time.AfterFunc(learnSessionTTL, func() {
		expireLearnSession(mac, sess.StartedAt)
	})
	deviceLearnSessions[mac] = sess
	deviceLearnMu.Unlock()

	if err := learnFirewallApplier(); err != nil {
		deviceLearnMu.Lock()
		if cur := deviceLearnSessions[mac]; cur == sess {
			if cur.timer != nil {
				cur.timer.Stop()
			}
			if prev != nil {
				deviceLearnSessions[mac] = prev
			} else {
				delete(deviceLearnSessions, mac)
			}
		}
		deviceLearnMu.Unlock()
		return LearnSessionView{}, fmt.Errorf("failed to enable learn firewall rule: %w", err)
	}

	return buildLearnSessionView(sess.learnSessionSnapshot, nil, "", now), nil
}

func expireLearnSession(mac string, startedAt time.Time) {
	// Read final logs before removing nft rules so short bursts are preserved.
	var snap learnSessionSnapshot
	deviceLearnMu.Lock()
	s := deviceLearnSessions[mac]
	if s == nil || !s.Active || !s.StartedAt.Equal(startedAt) {
		deviceLearnMu.Unlock()
		return
	}
	snap = s.learnSessionSnapshot
	snap.SourceNetworks = append([]string(nil), s.SourceNetworks...)
	deviceLearnMu.Unlock()

	flows, _ := captureLearnFlows(snap)

	now := time.Now()
	deviceLearnMu.Lock()
	s = deviceLearnSessions[mac]
	if s == nil || !s.Active || !s.StartedAt.Equal(startedAt) {
		deviceLearnMu.Unlock()
		return
	}
	s.Active = false
	s.StoppedAt = now
	s.timer = nil
	if len(flows) > 0 {
		s.flows = flows
	}
	deviceLearnMu.Unlock()

	_ = learnFirewallApplier()
}

func stopLearnSession(macIn string, reapplyFirewall bool) (LearnSessionView, bool, error) {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return LearnSessionView{}, false, err
	}

	deviceLearnMu.Lock()
	s := deviceLearnSessions[mac]
	if s == nil {
		deviceLearnMu.Unlock()
		return LearnSessionView{MAC: mac, SourceNetworks: []string{}, Flows: []LearnedFlow{}}, false, nil
	}
	wasActive := s.Active
	snap := s.learnSessionSnapshot
	snap.SourceNetworks = append([]string(nil), s.SourceNetworks...)
	cachedFlows := append([]LearnedFlow(nil), s.flows...)
	deviceLearnMu.Unlock()

	var logWarn string
	if wasActive {
		if latest, err := captureLearnFlows(snap); err == nil {
			if len(latest) > 0 {
				cachedFlows = latest
			}
		} else {
			logWarn = err.Error()
		}
	}

	now := time.Now()
	deviceLearnMu.Lock()
	s = deviceLearnSessions[mac]
	if s != nil {
		wasActive = s.Active
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		if s.Active {
			s.Active = false
			s.StoppedAt = now
		}
		if cachedFlows != nil {
			s.flows = cachedFlows
		}
		snap = s.learnSessionSnapshot
		snap.SourceNetworks = append([]string(nil), s.SourceNetworks...)
		cachedFlows = append([]LearnedFlow(nil), s.flows...)
	}
	deviceLearnMu.Unlock()

	if wasActive && reapplyFirewall {
		_ = learnFirewallApplier()
	}
	return buildLearnSessionView(snap, cachedFlows, logWarn, now), wasActive, nil
}

func getLearnSessionView(macIn string) (LearnSessionView, error) {
	mac, err := normalizeMAC(macIn)
	if err != nil {
		return LearnSessionView{}, err
	}
	now := time.Now()
	deviceLearnMu.Lock()
	expiredAny := pruneExpiredLearnLocked(now)
	s := deviceLearnSessions[mac]
	if s == nil {
		deviceLearnMu.Unlock()
		if expiredAny {
			_ = learnFirewallApplier()
		}
		return LearnSessionView{MAC: mac, SourceNetworks: []string{}, Flows: []LearnedFlow{}}, nil
	}
	snap := s.learnSessionSnapshot
	snap.SourceNetworks = append([]string(nil), s.SourceNetworks...)
	cachedFlows := append([]LearnedFlow(nil), s.flows...)
	deviceLearnMu.Unlock()

	if expiredAny {
		_ = learnFirewallApplier()
	}

	var logWarn string
	if snap.Active {
		latest, err := captureLearnFlows(snap)
		if err != nil {
			logWarn = err.Error()
		} else if len(latest) > 0 {
			cachedFlows = latest
			deviceLearnMu.Lock()
			if cur := deviceLearnSessions[mac]; cur != nil && cur.StartedAt.Equal(snap.StartedAt) {
				cur.flows = append([]LearnedFlow(nil), latest...)
			}
			deviceLearnMu.Unlock()
		}
	}
	return buildLearnSessionView(snap, cachedFlows, logWarn, time.Now()), nil
}

func buildLearnSessionView(snap learnSessionSnapshot, flows []LearnedFlow, logWarn string, now time.Time) LearnSessionView {
	rem := 0
	if snap.Active {
		secs := int(math.Ceil(snap.ExpiresAt.Sub(now).Seconds()))
		if secs > 0 {
			rem = secs
		}
	}
	if flows == nil {
		flows = []LearnedFlow{}
	}
	sources := append([]string(nil), snap.SourceNetworks...)
	if sources == nil {
		sources = []string{}
	}
	view := LearnSessionView{
		MAC:              snap.MAC,
		Active:           snap.Active,
		Interface:        snap.Interface,
		ReservedIP:       snap.ReservedIP,
		SourceNetworks:   sources,
		RemainingSeconds: rem,
		Flows:            flows,
		LogWarning:       logWarn,
	}
	if !snap.StartedAt.IsZero() {
		view.StartedAt = snap.StartedAt.Format(time.RFC3339)
	}
	if !snap.ExpiresAt.IsZero() {
		view.ExpiresAt = snap.ExpiresAt.Format(time.RFC3339)
	}
	return view
}

func captureLearnFlows(snap learnSessionSnapshot) ([]LearnedFlow, error) {
	raw, err := learnKernelLogReader()
	if err != nil {
		return nil, fmt.Errorf("could not read kernel firewall logs: %v", err)
	}
	sourceNets := sourceCIDRMap(snap.SourceNetworks)
	return parseLearnKernelLogs(raw, snap, sourceNets), nil
}

func sourceCIDRMap(ifaces []string) map[string]*net.IPNet {
	out := make(map[string]*net.IPNet, len(ifaces))
	for _, name := range ifaces {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		if _, subnet, ok := interfaceIPv4Subnet(*ifc); ok && subnet != nil {
			out[name] = subnet
		}
	}
	return out
}

type learnedFlowKey struct {
	Direction string
	Proto     string
	DstPort   int
}

func parseLearnKernelLogs(raw string, session learnSessionSnapshot, sourceNets map[string]*net.IPNet) []LearnedFlow {
	agg := map[learnedFlowKey]*LearnedFlow{}
	minTS := session.StartedAt.Add(-500 * time.Millisecond)

	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, learnLogPrefix) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		secFloat, err := strconv.ParseFloat(fields[0], 64)
		if err != nil || math.IsNaN(secFloat) || math.IsInf(secFloat, 0) || secFloat <= 0 {
			continue
		}
		sec, frac := math.Modf(secFloat)
		ts := time.Unix(int64(sec), int64(frac*1e9))
		if !session.StartedAt.IsZero() && ts.Before(minTS) {
			continue
		}
		if !session.Active && !session.StoppedAt.IsZero() && ts.After(session.StoppedAt.Add(time.Second)) {
			continue
		}

		var inIf, outIf, srcStr, dstStr, proto string
		var spt, dpt int
		for _, tok := range fields[1:] {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			switch k {
			case "IN":
				inIf = v
			case "OUT":
				outIf = v
			case "SRC":
				srcStr = v
			case "DST":
				dstStr = v
			case "PROTO":
				proto = strings.ToUpper(v)
			case "SPT":
				if p, err := strconv.Atoi(v); err == nil && p >= 0 && p <= 65535 {
					spt = p
				}
			case "DPT":
				if p, err := strconv.Atoi(v); err == nil && p >= 0 && p <= 65535 {
					dpt = p
				}
			}
		}

		if proto == "" {
			continue
		}
		srcIP := net.ParseIP(srcStr).To4()
		dstIP := net.ParseIP(dstStr).To4()
		if srcIP == nil || dstIP == nil {
			continue
		}

		var dir string
		switch {
		case inIf == session.Interface && srcIP.String() == session.ReservedIP:
			if sub := sourceNets[outIf]; sub != nil && sub.Contains(dstIP) {
				dir = "device_to_source"
			}
		case outIf == session.Interface && dstIP.String() == session.ReservedIP:
			if sub := sourceNets[inIf]; sub != nil && sub.Contains(srcIP) {
				dir = "source_to_device"
			}
		}
		if dir == "" {
			continue
		}

		key := learnedFlowKey{Direction: dir, Proto: proto, DstPort: dpt}
		entry, exists := agg[key]
		if !exists {
			if len(agg) >= maxLearnedFlows {
				continue
			}
			agg[key] = &LearnedFlow{
				Direction: dir,
				Proto:     proto,
				SrcIP:     srcIP.String(),
				DstIP:     dstIP.String(),
				SrcPort:   spt,
				DstPort:   dpt,
				InIface:   inIf,
				OutIface:  outIf,
				Packets:   1,
				FirstSeen: ts,
				LastSeen:  ts,
			}
			continue
		}
		entry.Packets++
		if ts.Before(entry.FirstSeen) {
			entry.FirstSeen = ts
		}
		if ts.After(entry.LastSeen) {
			entry.LastSeen = ts
			entry.SrcIP = srcIP.String()
			entry.DstIP = dstIP.String()
			if spt > 0 {
				entry.SrcPort = spt
			}
		}
	}

	out := make([]LearnedFlow, 0, len(agg))
	for _, f := range agg {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Packets != out[j].Packets {
			return out[i].Packets > out[j].Packets
		}
		if out[i].Direction != out[j].Direction {
			return out[i].Direction < out[j].Direction
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].DstPort < out[j].DstPort
	})
	return out
}
