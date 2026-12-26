package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// hostHeaderAllowed implements the Host allowlist (P2-3). IP literals and
// localhost are always accepted (not DNS-rebindable); hostnames must be listed
// in config.allowed_hosts. If no allowlist is configured, behaviour is unchanged.
func hostHeaderAllowed(hostport string) bool {
	configLock.RLock()
	allowedHosts := config.AllowedHosts
	configLock.RUnlock()
	if len(allowedHosts) == 0 {
		return true
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) != nil || strings.EqualFold(host, "localhost") {
		return true
	}
	for _, a := range allowedHosts {
		if strings.EqualFold(a, host) {
			return true
		}
	}
	return false
}

// securityHeadersMiddleware sets every security header in one place and
// enforces the Host allowlist. It must wrap the CORS middleware.
func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostHeaderAllowed(r.Host) {
			log.Printf("SECURITY: Rejected request with unrecognised Host %q from %s", r.Host, r.RemoteAddr)
			respondWithError(w, ErrGenericForbidden, "Misdirected request", http.StatusMisdirectedRequest, nil)
			return
		}
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-XSS-Protection", "0") // legacy auditor is itself an attack surface; rely on CSP
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// expensiveOpsMiddleware rate-limits costly endpoints per client IP and allows
// only one such operation to run at a time (global semaphore).
var expensiveSem = make(chan struct{}, 1)

func expensiveOpsMiddleware(next http.Handler) http.Handler {
	opLimiter := NewRateLimiter()    // 5 per 10 min
	backupLimiter := NewRateLimiter() // 2 per 10 min
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		ip := getClientIP(r)
		switch r.URL.Path {
		case "/api/backup/create":
			if !backupLimiter.Allow(ip, 2, 10*time.Minute) {
				respondWithError(w, ErrGenericInvalidRequest, "Too many backup requests. Try again later.", http.StatusTooManyRequests, nil)
				return
			}
		case "/api/backup/restore", "/api/backup/restore-local", "/api/system/update/apply", "/api/diagnostics/speedtest":
			if !opLimiter.Allow(ip, 5, 10*time.Minute) {
				respondWithError(w, ErrGenericInvalidRequest, "Too many requests. Try again later.", http.StatusTooManyRequests, nil)
				return
			}
			select {
			case expensiveSem <- struct{}{}:
				defer func() { <-expensiveSem }()
			default:
				respondWithError(w, ErrGenericInvalidRequest, "Another maintenance operation is already running", http.StatusTooManyRequests, nil)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func enableCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Get allowed origins from config
		configLock.RLock()
		allowedOrigins := config.CORS.AllowedOrigins
		configLock.RUnlock()

		// Default to empty (same-origin only) in production, but localhost:5173 in testing/dev
		if len(allowedOrigins) == 0 {
			if isTesting || os.Getenv("ENV") == "development" {
				allowedOrigins = []string{"http://localhost:5173"}
			} else {
				allowedOrigins = []string{}
			}
		}

		origin := r.Header.Get("Origin")
		allowed := false

		if origin != "" {
			// Check if same-origin (matches Host)
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			sameOrigin := fmt.Sprintf("%s://%s", scheme, r.Host)
			if origin == sameOrigin && hostHeaderAllowed(r.Host) {
				allowed = true
			}

			// Check allowed origins config
			if !allowed {
				for _, allowedOrigin := range allowedOrigins {
					if origin == allowedOrigin {
						allowed = true
						break
					}
				}
			}

			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS, PUT, DELETE")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CSRF-Token")
			} else {
				log.Printf("SECURITY: Blocked CORS request from unauthorized origin: %s", origin)
			}
		}

		// NOTE: security headers (CSP, HSTS, ...) are set in exactly one place:
		// securityHeadersMiddleware, so nothing here can overwrite them.
		w.Header().Add("Vary", "Origin")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// maxBodyMiddleware wraps all request bodies with http.MaxBytesReader to prevent
// memory exhaustion attacks (Go's equivalent of buffer overflow protection).
// SECURITY: This is a defense-in-depth measure — individual endpoints with
// multipart forms already have their own ParseMultipartForm limits.
func maxBodyMiddleware(next http.Handler, maxBytes int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Skip body limit for multipart uploads (they have their own limits)
		contentType := r.Header.Get("Content-Type")
		if r.Body != nil && !strings.HasPrefix(contentType, "multipart/") {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// --- Audit Helpers ---

func isTrustedProxyIP(ip string, trustedProxies []string) bool {
	if ip == "127.0.0.1" || ip == "::1" {
		return true
	}
	parsedIP := net.ParseIP(ip)
	for _, proxy := range trustedProxies {
		if proxy == ip {
			return true
		}
		if _, subnet, err := net.ParseCIDR(proxy); err == nil && parsedIP != nil && subnet.Contains(parsedIP) {
			return true
		}
	}
	return false
}

// getClientIP extracts the client IP address from the request
func getClientIP(r *http.Request) string {
	configLock.RLock()
	trust := config.TrustProxies
	trustedProxies := config.TrustedProxies
	configLock.RUnlock()

	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !trust || !isTrustedProxyIP(ip, trustedProxies) {
		return ip
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		ips := strings.Split(xff, ",")
		for i := len(ips) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(ips[i])
			if !isTrustedProxyIP(candidate, trustedProxies) {
				return candidate
			}
		}
		return strings.TrimSpace(ips[0])
	}

	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	return ip
}

