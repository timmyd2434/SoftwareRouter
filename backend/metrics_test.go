package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetMetricsSummaryAndPrometheus(t *testing.T) {
	// Summary JSON (Homepage customapi compatible)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/metrics/summary", nil)
	getMetricsSummary(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from getMetricsSummary, got %d", rec.Code)
	}
	var summary MetricsSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatalf("invalid JSON from getMetricsSummary: %v", err)
	}
	if summary.AdBlocker == "" {
		t.Fatal("expected ad_blocker to default to non-empty string")
	}

	// Prometheus text format
	promRec := httptest.NewRecorder()
	promReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	getPrometheusMetrics(promRec, promReq)

	if promRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from getPrometheusMetrics, got %d", promRec.Code)
	}
	body := promRec.Body.String()
	for _, expected := range []string{
		"softrouter_uptime_seconds",
		"softrouter_memory_total_bytes",
		"softrouter_firewall_enabled",
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("expected %q in Prometheus output", expected)
		}
	}
}
