package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Validation regex for hostnames/IPs to prevent command injection
var hostRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

type PingRequest struct {
	Target string `json:"target"`
	Count  int    `json:"count"`
}

type TracerouteRequest struct {
	Target string `json:"target"`
}

type LogRequest struct {
	Lines int `json:"lines"`
}

type ToolResponse struct {
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}

// handlePing executes the ping command
func handlePing(w http.ResponseWriter, r *http.Request) {
	var req PingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	if !hostRegex.MatchString(req.Target) {
		http.Error(w, "Invalid target format", http.StatusBadRequest)
		return
	}

	if req.Count < 1 || req.Count > 10 {
		req.Count = 4
	}

	// Ping command: ping -c <count> -W 2 <target>
	// -W 2: Wait 2 seconds for response
	output, err := runPrivilegedCombinedOutput("ping", "-c", strconv.Itoa(req.Count), "-W", "2", req.Target)

	resp := ToolResponse{
		Output: string(output),
	}
	if err != nil {
		resp.Error = err.Error()
	}

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, resp)
}

// handleTraceroute executes the traceroute command
func handleTraceroute(w http.ResponseWriter, r *http.Request) {
	var req TracerouteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	if !hostRegex.MatchString(req.Target) {
		http.Error(w, "Invalid target format", http.StatusBadRequest)
		return
	}

	// Traceroute command: traceroute -w 2 -m 15 <target>
	// -w 2: Wait 2 seconds
	// -m 15: Max hops 15 (faster)
	output, err := runPrivilegedCombinedOutput("traceroute", "-w", "2", "-m", "15", req.Target)

	resp := ToolResponse{
		Output: string(output),
	}
	if err != nil {
		resp.Error = err.Error()
	}

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, resp)
}

// handleSystemLogs retrieves journalctl logs for the service
func handleSystemLogs(w http.ResponseWriter, r *http.Request) {
	linesStr := r.URL.Query().Get("lines")
	lines := 50
	if l, err := strconv.Atoi(linesStr); err == nil && l > 0 && l <= 500 {
		lines = l
	}

	// journalctl -u softrouter -n <lines> --no-pager
	// If not running as a systemd service, this might return "No entries" or error.
	// Fallback: dmesg or just return a message.
	// For this environment, we might check if we can read /var/log/syslog or similar if not systemd.
	// But let's try journalctl first as it is standard.
	// Also include `-r` for reverse (newest first) ?? No, usually logs are oldest to newest.
	// Let's do standard order.
	output, err := runPrivilegedCombinedOutput("journalctl", "-u", "softrouter", "-n", strconv.Itoa(lines), "--no-pager")

	// If empty, it might be because the service name is wrong or we are running manually.
	// If running manually, maybe show the last few lines of the standard syslog or dmesg?
	// Let's stick to journalctl, assuming production deployment.
	// If output is empty, append a note.
	outStr := string(output)
	if len(outStr) == 0 || err != nil {
		outStr += "\n[No logs found via 'journalctl -u softrouter'. If running manually, check your terminal output.]"
	}

	resp := ToolResponse{
		Output: outStr,
	}

	w.Header().Set("Content-Type", "application/json")
	writeJSON(w, resp)
}

// handlePacketCapture runs a bounded tcpdump capture and streams the .pcap download.
func handlePacketCapture(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Interface string `json:"interface"`
		Count     int    `json:"count"`
		Filter    string `json:"filter"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		respondInvalidRequest(w, "Invalid capture request")
		return
	}
	if !isValidInterfaceName(req.Interface) {
		respondInvalidRequest(w, "Invalid interface name")
		return
	}
	if req.Count <= 0 {
		req.Count = 100
	}
	if req.Count > 500 {
		req.Count = 500
	}

	args := []string{"-i", req.Interface, "-c", strconv.Itoa(req.Count), "-nn", "-s", "1500", "-w", "-"}
	if f := strings.TrimSpace(req.Filter); f != "" {
		parts := strings.Fields(f)
		switch {
		case len(parts) == 1 && (parts[0] == "tcp" || parts[0] == "udp" || parts[0] == "icmp" || parts[0] == "arp"):
			args = append(args, parts[0])
		case len(parts) == 2 && parts[0] == "port":
			p, err := strconv.Atoi(parts[1])
			if err != nil || p < 1 || p > 65535 {
				respondInvalidRequest(w, "Invalid port filter")
				return
			}
			args = append(args, "port", strconv.Itoa(p))
		case len(parts) == 2 && parts[0] == "host":
			if net.ParseIP(parts[1]) == nil {
				respondInvalidRequest(w, "Invalid host IP filter")
				return
			}
			args = append(args, "host", parts[1])
		default:
			respondInvalidRequest(w, "Filter must be tcp, udp, icmp, arp, 'port <1-65535>', or 'host <ip>'")
			return
		}
	}

	pcapBytes, err := runPrivilegedOutput("tcpdump", args...)
	if err != nil {
		respondSystemError(w, ErrGenericInternalError, "Packet capture failed (ensure tcpdump is installed)", err)
		return
	}

	logAuditEvent(getUsernameFromToken(r), "diagnostics.tcpdump", req.Interface,
		fmt.Sprintf("{\"count\":%d}", req.Count), getClientIP(r), true)

	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"capture-%s.pcap\"", req.Interface))
	_, _ = w.Write(pcapBytes)
}

// handleLiveLogsStream streams recent journalctl lines over Server-Sent Events (SSE).
func handleLiveLogsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	source := r.URL.Query().Get("source")
	args := []string{"-u", "softrouter", "-n", "50", "--no-pager"}
	if source == "kernel" {
		args = []string{"-k", "-n", "50", "-o", "short-unix", "--no-pager"}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	var lastSnapshot string
	sendSnapshot := func() {
		out, err := runPrivilegedCombinedOutput("journalctl", args...)
		if err != nil {
			return
		}
		text := string(out)
		if text == lastSnapshot {
			return
		}
		lastSnapshot = text
		payload, _ := json.Marshal(map[string]string{"logs": text})
		fmt.Fprintf(w, "data: %s\n\n", payload)
		flusher.Flush()
	}

	sendSnapshot()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			sendSnapshot()
		}
	}
}
