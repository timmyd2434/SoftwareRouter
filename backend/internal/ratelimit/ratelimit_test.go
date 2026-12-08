package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiterAllowAndBlock(t *testing.T) {
	rl := New()

	for i := 0; i < 3; i++ {
		if !rl.Allow("10.0.0.5", 3, time.Minute) {
			t.Fatalf("expected request %d to be allowed", i+1)
		}
	}
	if rl.Allow("10.0.0.5", 3, time.Minute) {
		t.Fatal("expected 4th request to be rate-limited")
	}
	if rem := rl.GetRemaining("10.0.0.5", 3, time.Minute); rem != 0 {
		t.Fatalf("expected 0 remaining, got %d", rem)
	}
	if !rl.Allow("10.0.0.6", 3, time.Minute) {
		t.Fatal("expected different IP to have its own bucket")
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	rl := New()
	handler := Middleware(rl, 1, time.Minute, func(r *http.Request) string {
		return "192.168.1.10"
	})(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rec1 := httptest.NewRecorder()
	handler(rec1, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec1.Code)
	}

	rec2 := httptest.NewRecorder()
	handler(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec2.Code)
	}
}
