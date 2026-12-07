package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// SourceNetwork describes a non-WAN, non-isolated interface that may be allowed to reach a
// registered isolated device.
type SourceNetwork struct {
	Interface string `json:"interface"`
	Network   string `json:"network"`
}

func interfaceIPv4Subnet(ifc net.Interface) (net.IP, *net.IPNet, bool) {
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, nil, false
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		v4 := ipn.IP.To4()
		if v4 == nil {
			continue
		}
		mask := ipn.Mask
		if len(mask) == net.IPv6len {
			mask = mask[12:]
		}
		if len(mask) != net.IPv4len {
			continue
		}
		subnet := &net.IPNet{IP: v4.Mask(mask), Mask: mask}
		return v4, subnet, true
	}
	return nil, nil, false
}

// interfaceIPv6Subnet returns the first non-link-local IPv6 address and subnet prefix on ifc.
func interfaceIPv6Subnet(ifc net.Interface) (net.IP, *net.IPNet, bool) {
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, nil, false
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP == nil || ipn.IP.To4() != nil {
			continue
		}
		v6 := ipn.IP.To16()
		if v6 == nil || v6.IsLinkLocalUnicast() || v6.IsLoopback() || v6.IsMulticast() || v6.IsUnspecified() {
			continue
		}
		if len(ipn.Mask) != net.IPv6len {
			continue
		}
		subnet := &net.IPNet{IP: v6.Mask(ipn.Mask), Mask: ipn.Mask}
		return v6, subnet, true
	}
	return nil, nil, false
}

func collectInterfaceIPv6CIDRs(interfaces []string) map[string]string {
	out := make(map[string]string, len(interfaces))
	for _, name := range interfaces {
		if name == "wg0" {
			continue
		}
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagMulticast == 0 {
			continue
		}
		if _, subnet, ok := interfaceIPv6Subnet(*ifc); ok {
			out[name] = subnet.String()
		}
	}
	return out
}

// collectSourceCIDRs maps each LAN interface name to its canonical IPv4 subnet CIDR.
func collectSourceCIDRs(lanInterfaces []string) map[string]string {
	out := make(map[string]string, len(lanInterfaces))
	for _, name := range lanInterfaces {
		if name == "wg0" {
			continue
		}
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagMulticast == 0 {
			continue
		}
		if _, subnet, ok := interfaceIPv4Subnet(*ifc); ok {
			out[name] = subnet.String()
		}
	}
	return out
}

// availableSourceNetworks lists all non-WAN, non-isolated multicast-capable interfaces with IPv4
// subnets that can host phone/client apps (SSDP/control).
func availableSourceNetworks() []SourceNetwork {
	_, lanIfaces, guestIfaces, _ := classifyFirewallInterfaces()
	guestSet := make(map[string]bool, len(guestIfaces))
	for _, g := range guestIfaces {
		guestSet[g] = true
	}
	var out []SourceNetwork
	for _, name := range lanIfaces {
		if guestSet[name] || name == "wg0" {
			continue
		}
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagMulticast == 0 {
			continue
		}
		if _, subnet, ok := interfaceIPv4Subnet(*ifc); ok {
			out = append(out, SourceNetwork{Interface: name, Network: subnet.String()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Interface < out[j].Interface })
	return out
}

func safeDeviceAccessComment(label, fallback string) string {
	s := strings.TrimSpace(label)
	if s == "" {
		s = fallback
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`"\;${}`, r) {
			continue
		}
		b.WriteRune(r)
		count++
		if count >= 48 {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return fallback
	}
	return out
}

func validDeviceAccessTarget(d AccessDevice, guestSet map[string]bool) bool {
	if !d.Enabled || (len(activePresetsForDevice(d)) == 0 && len(d.CustomRules) == 0) || len(d.SourceNetworks) == 0 {
		return false
	}
	if !isValidInterfaceName(d.Interface) || !guestSet[d.Interface] {
		return false
	}
	ip := net.ParseIP(d.ReservedIP)
	return ip != nil && ip.To4() != nil
}

func scopedSourceAddrs(ipn *net.IPNet, allowedSourceIPs []string) []string {
	if len(allowedSourceIPs) == 0 {
		return []string{ipn.String()}
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range allowedSourceIPs {
		v4 := net.ParseIP(strings.TrimSpace(raw)).To4()
		if v4 == nil || !ipn.Contains(v4) {
			continue
		}
		canon := v4.String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out
}

func formatCustomPortExpr(r CustomPortRule) string {
	if r.PortEnd > r.Port {
		return fmt.Sprintf("%s dport %d-%d", r.Proto, r.Port, r.PortEnd)
	}
	return fmt.Sprintf("%s dport %d", r.Proto, r.Port)
}

func deviceHasActiveSource(d AccessDevice, lanSet, guestSet map[string]bool, sourceCIDRs map[string]string) bool {
	for _, src := range d.SourceNetworks {
		if !isValidInterfaceName(src) || !lanSet[src] || guestSet[src] {
			continue
		}
		if cidr := sourceCIDRs[src]; cidr != "" {
			if _, _, err := net.ParseCIDR(cidr); err == nil {
				return true
			}
		}
	}
	return false
}

// writeDeviceAccessWoLRedirect intercepts unicast Wake-on-LAN packets (UDP 7/9) directed from
// authorized LAN controllers to a sleeping device's reserved IP and delivers them locally to
// softrouter-discovery's WoL relay so they are emitted as L2 broadcasts on the IoT interface.
func writeDeviceAccessWoLRedirect(b *strings.Builder, lanInterfaces, guestInterfaces []string, sourceCIDRs map[string]string, devices []AccessDevice, labelOf func(string) string) {
	if len(devices) == 0 || len(guestInterfaces) == 0 {
		return
	}
	lanSet := make(map[string]bool, len(lanInterfaces))
	for _, l := range lanInterfaces {
		lanSet[l] = true
	}
	guestSet := make(map[string]bool, len(guestInterfaces))
	for _, g := range guestInterfaces {
		guestSet[g] = true
	}
	for _, d := range devices {
		if !validDeviceAccessTarget(d, guestSet) {
			continue
		}
		hasWoL := false
		for _, preset := range activePresetsForDevice(d) {
			for _, rule := range preset.Forward {
				if rule.Direction == "source_to_device" && rule.Proto == "udp" && strings.Contains(rule.DstPorts, "9") {
					hasWoL = true
					break
				}
			}
			if hasWoL {
				break
			}
		}
		if !hasWoL {
			continue
		}
		lbl := d.MAC
		if labelOf != nil {
			lbl = labelOf(d.MAC)
		}
		comment := safeDeviceAccessComment(lbl, d.MAC)
		seenSrc := map[string]bool{}
		for _, src := range d.SourceNetworks {
			if seenSrc[src] || !isValidInterfaceName(src) || !lanSet[src] || guestSet[src] {
				continue
			}
			seenSrc[src] = true
			ip, ipn, err := net.ParseCIDR(sourceCIDRs[src])
			if err != nil || ip.To4() == nil || ipn == nil {
				continue
			}
			for _, saddr := range scopedSourceAddrs(ipn, d.AllowedSourceIPs) {
				b.WriteString(fmt.Sprintf("    iifname \"%s\" ip saddr %s ip daddr %s udp dport { 7, 9 } counter redirect comment \"Device Access: %s (wol relay)\"\n",
					src, saddr, d.ReservedIP, comment))
			}
		}
	}
}

// writeDeviceAccessInputRules opens preset-defined discovery input ports (such as SSDP sport 1900
// or mDNS sport 5353) from registered devices on isolated networks so the discovery responder can
// receive replies to its own probes.
func writeDeviceAccessInputRules(b *strings.Builder, lanInterfaces, guestInterfaces []string, sourceCIDRs map[string]string, devices []AccessDevice, labelOf func(string) string) {
	if len(devices) == 0 || len(guestInterfaces) == 0 {
		return
	}
	lanSet := make(map[string]bool, len(lanInterfaces))
	for _, l := range lanInterfaces {
		lanSet[l] = true
	}
	guestSet := make(map[string]bool, len(guestInterfaces))
	for _, g := range guestInterfaces {
		guestSet[g] = true
	}
	for _, d := range devices {
		if !validDeviceAccessTarget(d, guestSet) || !deviceHasActiveSource(d, lanSet, guestSet, sourceCIDRs) {
			continue
		}
		lbl := d.MAC
		if labelOf != nil {
			lbl = labelOf(d.MAC)
		}
		comment := safeDeviceAccessComment(lbl, d.MAC)
		for _, preset := range activePresetsForDevice(d) {
			for _, rule := range preset.Input {
				if rule.Direction != "device_to_router" {
					continue
				}
				b.WriteString(fmt.Sprintf("    iifname \"%s\" ip saddr %s %s counter accept comment \"Device Access %s: %s\"\n",
					d.Interface, d.ReservedIP, formatPresetPortRuleExpr(rule), safeDeviceAccessComment(rule.Label, preset.ID), comment))
				if rule.IPv6 {
					b.WriteString(fmt.Sprintf("    iifname \"%s\" ip6 daddr ff02::fb %s counter accept comment \"Device Access %s v6: %s\"\n",
						d.Interface, formatPresetPortRuleExpr(rule), safeDeviceAccessComment(rule.Label, preset.ID), comment))
					if v6 := net.ParseIP(d.ReservedIPv6); v6 != nil && v6.To4() == nil {
						b.WriteString(fmt.Sprintf("    iifname \"%s\" ip6 saddr %s %s counter accept comment \"Device Access %s v6: %s\"\n",
							d.Interface, v6.String(), formatPresetPortRuleExpr(rule), safeDeviceAccessComment(rule.Label, preset.ID), comment))
					}
				}
			}
		}
	}
}

// writeDeviceAccessForwardRules allows chosen LAN subnets (or controller IPs) to exchange traffic
// defined by the registered device's active presets and custom port rules.
func writeDeviceAccessForwardRules(b *strings.Builder, lanInterfaces, guestInterfaces []string, sourceCIDRs map[string]string, devices []AccessDevice, labelOf func(string) string) {
	writeDeviceAccessForwardRulesWithV6(b, lanInterfaces, guestInterfaces, sourceCIDRs, nil, nil, devices, labelOf)
}

func writeDeviceAccessForwardRulesWithV6(b *strings.Builder, lanInterfaces, guestInterfaces []string, sourceCIDRs, sourceV6CIDRs, guestV6CIDRs map[string]string, devices []AccessDevice, labelOf func(string) string) {
	if len(devices) == 0 || len(guestInterfaces) == 0 {
		return
	}
	lanSet := make(map[string]bool, len(lanInterfaces))
	for _, l := range lanInterfaces {
		lanSet[l] = true
	}
	guestSet := make(map[string]bool, len(guestInterfaces))
	for _, g := range guestInterfaces {
		guestSet[g] = true
	}
	for _, d := range devices {
		if !validDeviceAccessTarget(d, guestSet) {
			continue
		}
		presets := activePresetsForDevice(d)
		customRules, cerr := validateAndNormalizeCustomRules(d.CustomRules)
		if cerr != nil {
			customRules = nil
		}
		if len(presets) == 0 && len(customRules) == 0 {
			continue
		}
		lbl := d.MAC
		if labelOf != nil {
			lbl = labelOf(d.MAC)
		}
		comment := safeDeviceAccessComment(lbl, d.MAC)
		seenSrc := map[string]bool{}
		for _, src := range d.SourceNetworks {
			if seenSrc[src] || !isValidInterfaceName(src) || !lanSet[src] || guestSet[src] {
				continue
			}
			seenSrc[src] = true
			cidr := sourceCIDRs[src]
			ip, ipn, err := net.ParseCIDR(cidr)
			if err != nil || ip.To4() == nil || ipn == nil {
				continue
			}
			saddrs := scopedSourceAddrs(ipn, d.AllowedSourceIPs)
			for _, saddr := range saddrs {
				for _, preset := range presets {
					for _, rule := range preset.Forward {
						expr := formatPresetPortRuleExpr(rule)
						ruleComment := safeDeviceAccessComment(rule.Label, preset.ID)
						switch rule.Direction {
						case "source_to_device":
							b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip saddr %s ip daddr %s %s counter accept comment \"Device Access: %s (%s)\"\n",
								src, d.Interface, saddr, d.ReservedIP, expr, comment, ruleComment))
						case "device_to_source":
							b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip saddr %s ip daddr %s %s counter accept comment \"Device Access: %s (%s)\"\n",
								d.Interface, src, d.ReservedIP, saddr, expr, comment, ruleComment))
						}
					}
				}
				for _, cr := range customRules {
					expr := formatCustomPortExpr(cr)
					switch cr.Direction {
					case "source_to_device":
						b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip saddr %s ip daddr %s %s counter accept comment \"Device Access: %s (custom)\"\n",
							src, d.Interface, saddr, d.ReservedIP, expr, comment))
					case "device_to_source":
						b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip saddr %s ip daddr %s %s counter accept comment \"Device Access: %s (custom)\"\n",
							d.Interface, src, d.ReservedIP, saddr, expr, comment))
					}
				}
			}

			// Emit scoped IPv6 forward rules for IPv6-enabled presets (e.g. Matter) when both LAN and IoT have non-link-local IPv6 prefixes.
			if srcV6 := sourceV6CIDRs[src]; srcV6 != "" {
				_, srcV6Net, v6err := net.ParseCIDR(srcV6)
				dstV6 := ""
				if v6 := net.ParseIP(d.ReservedIPv6); v6 != nil && v6.To4() == nil {
					dstV6 = v6.String()
				} else if gv6 := guestV6CIDRs[d.Interface]; gv6 != "" {
					dstV6 = gv6
				}
				if v6err == nil && srcV6Net != nil && dstV6 != "" {
					for _, preset := range presets {
						for _, rule := range preset.Forward {
							if !rule.IPv6 {
								continue
							}
							expr := formatPresetPortRuleExpr(rule)
							ruleComment := safeDeviceAccessComment(rule.Label, preset.ID)
							switch rule.Direction {
							case "source_to_device":
								b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip6 saddr %s ip6 daddr %s %s counter accept comment \"Device Access: %s (%s v6)\"\n",
									src, d.Interface, srcV6Net.String(), dstV6, expr, comment, ruleComment))
							case "device_to_source":
								b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip6 saddr %s ip6 daddr %s %s counter accept comment \"Device Access: %s (%s v6)\"\n",
									d.Interface, src, dstV6, srcV6Net.String(), expr, comment, ruleComment))
							}
						}
					}
				}
			}
		}
	}
}

// writeDeviceAccessLearnRules emits temporary rate-limited log rules before the generic FORWARD
// drop log so blocked flows between an actively learning device and its selected source networks
// can be inspected without weakening isolation.
func writeDeviceAccessLearnRules(b *strings.Builder, lanInterfaces, guestInterfaces []string, sourceCIDRs map[string]string, devices []AccessDevice, sessions []learnSessionSnapshot) {
	if len(sessions) == 0 || len(devices) == 0 || len(guestInterfaces) == 0 {
		return
	}
	lanSet := make(map[string]bool, len(lanInterfaces))
	for _, l := range lanInterfaces {
		lanSet[l] = true
	}
	guestSet := make(map[string]bool, len(guestInterfaces))
	for _, g := range guestInterfaces {
		guestSet[g] = true
	}
	devByMAC := make(map[string]AccessDevice, len(devices))
	for _, d := range devices {
		if validDeviceAccessTarget(d, guestSet) {
			devByMAC[d.MAC] = d
		}
	}
	for _, sess := range sessions {
		if !sess.Active {
			continue
		}
		dev, ok := devByMAC[sess.MAC]
		if !ok {
			continue
		}
		allowedSrc := make(map[string]bool, len(dev.SourceNetworks))
		for _, s := range dev.SourceNetworks {
			allowedSrc[s] = true
		}
		seenSrc := map[string]bool{}
		for _, src := range sess.SourceNetworks {
			if seenSrc[src] || !allowedSrc[src] || !isValidInterfaceName(src) || !lanSet[src] || guestSet[src] {
				continue
			}
			seenSrc[src] = true
			cidr := sourceCIDRs[src]
			ip, ipn, err := net.ParseCIDR(cidr)
			if err != nil || ip.To4() == nil || ipn == nil {
				continue
			}
			b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip saddr %s ip daddr %s limit rate 60/minute burst 30 packets counter log prefix \"%s \"\n",
				src, dev.Interface, ipn.String(), dev.ReservedIP, learnLogPrefix))
			b.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" ip saddr %s ip daddr %s limit rate 60/minute burst 30 packets counter log prefix \"%s \"\n",
				dev.Interface, src, dev.ReservedIP, ipn.String(), learnLogPrefix))
		}
	}
}
