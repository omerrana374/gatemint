package middleware

import (
	"net/http"
	"sync"
	"time"
)

// ipBucket tracks request timestamps for a single IP.
type ipBucket struct {
	mu        sync.Mutex
	requests  []time.Time
}

// ipRateLimiter enforces a sliding-window request limit per IP.
type ipRateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*ipBucket
	limit    int           // max requests per window
	window   time.Duration // rolling window size
}

func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	rl := &ipRateLimiter{
		buckets: make(map[string]*ipBucket),
		limit:   limit,
		window:  window,
	}
	// Periodically clean up stale buckets
	go func() {
		for range time.Tick(5 * time.Minute) {
			rl.cleanup()
		}
	}()
	return rl
}

func (rl *ipRateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	b, ok := rl.buckets[ip]
	if !ok {
		b = &ipBucket{}
		rl.buckets[ip] = b
	}
	rl.mu.Unlock()

	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.window)

	// Evict old timestamps
	fresh := b.requests[:0]
	for _, t := range b.requests {
		if t.After(cutoff) {
			fresh = append(fresh, t)
		}
	}
	b.requests = fresh

	if len(b.requests) >= rl.limit {
		return false
	}
	b.requests = append(b.requests, now)
	return true
}

func (rl *ipRateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := time.Now().Add(-rl.window)
	for ip, b := range rl.buckets {
		b.mu.Lock()
		alive := false
		for _, t := range b.requests {
			if t.After(cutoff) {
				alive = true
				break
			}
		}
		b.mu.Unlock()
		if !alive {
			delete(rl.buckets, ip)
		}
	}
}

// Auth endpoints: 20 requests per minute per IP — strict
var authLimiter = newIPRateLimiter(20, time.Minute)

// RateLimitAuth is middleware for auth endpoints (login, signup, forgot-password).
// Returns 429 if the IP exceeds 20 requests/minute.
func RateLimitAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := realIP(r)
		if !authLimiter.allow(ip) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, `{"error":"too many requests — please try again later"}`, http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// realIP extracts the client IP, respecting common proxy headers.
func realIP(r *http.Request) string {
	if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
		return ip
	}
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	return r.RemoteAddr
}
