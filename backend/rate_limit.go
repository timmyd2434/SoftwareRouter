package main

import (
	"net/http"
	"time"

	"router-backend/internal/ratelimit"
)

// RateLimiter is an alias for internal/ratelimit.RateLimiter.
type RateLimiter = ratelimit.RateLimiter

// NewRateLimiter creates a new rate limiter.
func NewRateLimiter() *RateLimiter {
	return ratelimit.New()
}

// rateLimitMiddleware creates a rate limiting middleware.
func rateLimitMiddleware(limiter *RateLimiter, limit int, window time.Duration) func(http.HandlerFunc) http.HandlerFunc {
	return ratelimit.Middleware(limiter, limit, window, getClientIP)
}
