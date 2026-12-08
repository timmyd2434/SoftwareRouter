package main

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
)

// MetricsSummary is a flat JSON snapshot designed for Homepage customapi widgets
// and external monitoring dashboards.
type MetricsSummary struct {
	UptimeSeconds     uint64  `json:"uptime_seconds"`
	CPULoad1m         float64 `json:"cpu_load_1m"`
	CPULoad5m         float64 `json:"cpu_load_5m"`
	CPULoad15m        float64 `json:"cpu_load_15m"`
	MemoryUsedBytes   uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes  uint64  `json:"memory_total_bytes"`
	MemoryPercent     float64 `json:"memory_percent"`
	TotalRxBytes      uint64  `json:"total_rx_bytes"`
	TotalTxBytes      uint64  `json:"total_tx_bytes"`
	ActiveConnections int     `json:"active_connections"`
	WireGuardPeers    int     `json:"wireguard_peers"`
	FirewallEnabled   bool    `json:"firewall_enabled"`
	IPSEnabled        bool    `json:"ips_enabled"`
	AdBlocker         string  `json:"ad_blocker"`
}

func readProcUptimeSeconds() uint64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	val, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || val < 0 {
		return 0
	}
	return uint64(val)
}

func readProcLoadAvg() (float64, float64, float64) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15
}

func readProcMemoryBytes() (used uint64, total uint64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var memTotalKB, memAvailableKB uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			memAvailableKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	total = memTotalKB * 1024
	if memTotalKB >= memAvailableKB {
		used = (memTotalKB - memAvailableKB) * 1024
	}
	return used, total
}

func readProcNetDevStats() map[string][2]uint64 {
	out := make(map[string][2]uint64)
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		colonIdx := strings.Index(line, ":")
		if colonIdx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colonIdx])
		if iface == "" || iface == "lo" {
			continue
		}
		fields := strings.Fields(line[colonIdx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out[iface] = [2]uint64{rx, tx}
	}
	return out
}

func countActiveConntrack() int {
	data, err := os.ReadFile("/proc/net/nf_conntrack")
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}

func countWireGuardPeers() int {
	confBytes, err := readWireGuardConf()
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(confBytes), "\n") {
		if strings.TrimSpace(line) == "[Peer]" {
			count++
		}
	}
	return count
}

func collectMetricsSummary() (MetricsSummary, map[string][2]uint64) {
	l1, l5, l15 := readProcLoadAvg()
	memUsed, memTotal := readProcMemoryBytes()
	var memPct float64
	if memTotal > 0 {
		memPct = float64(memUsed) * 100.0 / float64(memTotal)
	}

	netStats := readProcNetDevStats()
	var totalRx, totalTx uint64
	for _, pair := range netStats {
		totalRx += pair[0]
		totalTx += pair[1]
	}

	cfg := loadConfig()
	adBlocker := cfg.AdBlocker
	if adBlocker == "" {
		adBlocker = "none"
	}

	summary := MetricsSummary{
		UptimeSeconds:     readProcUptimeSeconds(),
		CPULoad1m:         l1,
		CPULoad5m:         l5,
		CPULoad15m:        l15,
		MemoryUsedBytes:   memUsed,
		MemoryTotalBytes:  memTotal,
		MemoryPercent:     memPct,
		TotalRxBytes:      totalRx,
		TotalTxBytes:      totalTx,
		ActiveConnections: countActiveConntrack(),
		WireGuardPeers:    countWireGuardPeers(),
		FirewallEnabled:   cfg.FirewallEnabled,
		IPSEnabled:        cfg.IPSEnabled,
		AdBlocker:         adBlocker,
	}
	return summary, netStats
}

func getMetricsSummary(w http.ResponseWriter, r *http.Request) {
	summary, _ := collectMetricsSummary()
	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, summary)
}

func boolToFloat(b bool) int {
	if b {
		return 1
	}
	return 0
}

func getPrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	summary, netStats := collectMetricsSummary()

	var sb strings.Builder
	sb.WriteString("# HELP softrouter_uptime_seconds System uptime in seconds.\n")
	sb.WriteString("# TYPE softrouter_uptime_seconds gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_uptime_seconds %d\n", summary.UptimeSeconds))

	sb.WriteString("# HELP softrouter_cpu_load1 1-minute CPU load average.\n")
	sb.WriteString("# TYPE softrouter_cpu_load1 gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_cpu_load1 %.2f\n", summary.CPULoad1m))

	sb.WriteString("# HELP softrouter_memory_used_bytes Used memory in bytes.\n")
	sb.WriteString("# TYPE softrouter_memory_used_bytes gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_memory_used_bytes %d\n", summary.MemoryUsedBytes))

	sb.WriteString("# HELP softrouter_memory_total_bytes Total memory in bytes.\n")
	sb.WriteString("# TYPE softrouter_memory_total_bytes gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_memory_total_bytes %d\n", summary.MemoryTotalBytes))

	sb.WriteString("# HELP softrouter_active_connections Active conntrack entries.\n")
	sb.WriteString("# TYPE softrouter_active_connections gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_active_connections %d\n", summary.ActiveConnections))

	sb.WriteString("# HELP softrouter_wireguard_peers Configured WireGuard peers.\n")
	sb.WriteString("# TYPE softrouter_wireguard_peers gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_wireguard_peers %d\n", summary.WireGuardPeers))

	sb.WriteString("# HELP softrouter_firewall_enabled Whether the firewall is enabled (1=yes, 0=no).\n")
	sb.WriteString("# TYPE softrouter_firewall_enabled gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_firewall_enabled %d\n", boolToFloat(summary.FirewallEnabled)))

	sb.WriteString("# HELP softrouter_ips_enabled Whether Suricata IPS is enabled (1=yes, 0=no).\n")
	sb.WriteString("# TYPE softrouter_ips_enabled gauge\n")
	sb.WriteString(fmt.Sprintf("softrouter_ips_enabled %d\n", boolToFloat(summary.IPSEnabled)))

	ifaces := make([]string, 0, len(netStats))
	for iface := range netStats {
		ifaces = append(ifaces, iface)
	}
	sort.Strings(ifaces)

	sb.WriteString("# HELP softrouter_interface_rx_bytes Total received bytes per interface.\n")
	sb.WriteString("# TYPE softrouter_interface_rx_bytes counter\n")
	for _, iface := range ifaces {
		sb.WriteString(fmt.Sprintf("softrouter_interface_rx_bytes{interface=%q} %d\n", iface, netStats[iface][0]))
	}

	sb.WriteString("# HELP softrouter_interface_tx_bytes Total transmitted bytes per interface.\n")
	sb.WriteString("# TYPE softrouter_interface_tx_bytes counter\n")
	for _, iface := range ifaces {
		sb.WriteString(fmt.Sprintf("softrouter_interface_tx_bytes{interface=%q} %d\n", iface, netStats[iface][1]))
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(sb.String()))
}
