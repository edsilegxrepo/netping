// File: pkg/auth/ratelimit.go
//
// Objectives:
//   - Mitigate credential brute-force attempts against the web login endpoint.
//   - Bound memory growth when exposed to distributed or spoofed-IP login floods.
//
// Core Components:
//   - LoginRateLimiter: Mutex-guarded per-IP sliding-window tracker of failed authentication timestamps.
//
// Functionality & Data Flow:
//
//	Login Attempt -> Allow(ip) prunes expired timestamps -> permit if failures < maxAttempts
//	Failed Login  -> RecordFailure(ip) prunes stale entries (and all IPs if >= maxTrackedIPs) -> append timestamp
//	Success Login -> RecordSuccess(ip) clears failure history for ip

package auth

import (
	"sync"
	"time"
)

// ==================================================
// Constants, Types & Constructor
// ==================================================

const (
	// DefaultMaxLoginAttempts is the failed attempt limit per window before HTTP 429 throttling.
	DefaultMaxLoginAttempts = 5
	// DefaultRateLimitWindow is the sliding window duration tracked per client IP.
	DefaultRateLimitWindow = time.Minute
	// maxTrackedIPs bounds the failure map size to prevent unbounded memory growth under IP-spoof floods.
	maxTrackedIPs = 4096
)

// LoginRateLimiter enforces a per-IP sliding-window threshold on failed login attempts.
type LoginRateLimiter struct {
	mu           sync.Mutex
	failures     map[string][]time.Time
	maxAttempts  int
	windowPeriod time.Duration
}

// NewLoginRateLimiter creates a rate limiter allowing up to maxAttempts failures per windowPeriod.
func NewLoginRateLimiter(maxAttempts int, windowPeriod time.Duration) *LoginRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxLoginAttempts
	}
	if windowPeriod <= 0 {
		windowPeriod = DefaultRateLimitWindow
	}
	return &LoginRateLimiter{
		failures:     make(map[string][]time.Time),
		maxAttempts:  maxAttempts,
		windowPeriod: windowPeriod,
	}
}

// ==================================================
// Sliding-Window Enforcement & Helpers
// ==================================================

// Allow returns true if ip has not reached the failed-attempt threshold inside the current window.
func (rl *LoginRateLimiter) Allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.windowPeriod)

	attempts, exists := rl.failures[ip]
	if !exists {
		return true
	}

	valid := filterAfter(attempts, cutoff)
	if len(valid) == 0 {
		delete(rl.failures, ip)
		return true
	}
	rl.failures[ip] = valid
	return len(valid) < rl.maxAttempts
}

// RecordFailure logs a failed authentication attempt for ip and prunes stale entries.
func (rl *LoginRateLimiter) RecordFailure(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.windowPeriod)

	// Sweep all tracked IPs once map reaches capacity so expired entries do not leak memory.
	if len(rl.failures) >= maxTrackedIPs {
		for k, attempts := range rl.failures {
			valid := filterAfter(attempts, cutoff)
			if len(valid) == 0 {
				delete(rl.failures, k)
			} else {
				rl.failures[k] = valid
			}
		}
	}

	valid := filterAfter(rl.failures[ip], cutoff)
	rl.failures[ip] = append(valid, now)
}

// RecordSuccess clears any recorded failure history for ip after a successful login.
func (rl *LoginRateLimiter) RecordSuccess(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.failures, ip)
}

// filterAfter retains only failure timestamps strictly within the active sliding window.
func filterAfter(attempts []time.Time, cutoff time.Time) []time.Time {
	var valid []time.Time
	for _, ts := range attempts {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}
	return valid
}
