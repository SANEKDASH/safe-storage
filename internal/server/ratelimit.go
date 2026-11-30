package server

import (
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type clientLimiter struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// rateLimiter keeps one token bucket per client key.
type rateLimiter struct {
	mu      sync.Mutex
	clients map[string]*clientLimiter
	rate    rate.Limit
	burst   int
}

// initRateLimiter fills rl: r requests per second, up to burst at once.
func initRateLimiter(rl *rateLimiter, r rate.Limit, burst int) {
	rl.rate = r
	rl.burst = burst
	rl.clients = make(map[string]*clientLimiter)
}

// clientKey derives the limiter key from the remote address.
// Do NOT read X-Forwarded-For: any client can forge it.
func clientKey(r *http.Request, out *string) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	*out = host
}

// allow reports whether the client may proceed now.
func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	client := rl.clients[key]
	if client == nil {
		client = &clientLimiter{limiter: rate.NewLimiter(rl.rate, rl.burst)}
		rl.clients[key] = client
	}
	client.lastSeen = time.Now()
	rl.mu.Unlock()

	return client.limiter.Allow()
}

// cleanup drops clients not seen for maxAge, so the map cannot grow forever.
// main.go will call it periodically from a goroutine.
func (rl *rateLimiter) cleanup(maxAge time.Duration) {
	rl.mu.Lock()
	cutoff := time.Now().Add(-maxAge)
	for key, client := range rl.clients {
		if client.lastSeen.Before(cutoff) {
			delete(rl.clients, key)
		}
	}
	rl.mu.Unlock()
}

// middleware rejects clients over the limit with 429.
// A nil limiter disables limiting (tests rely on this).
func (rl *rateLimiter) middleware(next http.HandlerFunc) http.HandlerFunc {
	if rl == nil {
		return next
	}

	return func(w http.ResponseWriter, r *http.Request) {
		var key string
		clientKey(r, &key)
		if !rl.allow(key) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// CleanupLimiters drops stale clients from every limiter. main calls it periodically.
func (s *Server) CleanupLimiters(maxAge time.Duration) {
	for _, limiter := range [...]*rateLimiter{s.AuthLimiter, s.KeyLimiter, s.UploadLimiter} {
		if limiter != nil {
			limiter.cleanup(maxAge)
		}
	}
}

// InitLimiters installs the default limits.
func (s *Server) InitLimiters() {
	s.AuthLimiter = &rateLimiter{}
	initRateLimiter(s.AuthLimiter, 1, 5)
	s.KeyLimiter = &rateLimiter{}
	initRateLimiter(s.KeyLimiter, 0.5, 3)
	s.UploadLimiter = &rateLimiter{}
	initRateLimiter(s.UploadLimiter, 1, 10)
}
